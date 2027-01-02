#!/usr/bin/env bash
# Offline self-test of preflight.sh.
#
# Builds a scratch Git repository with one commit on main. It holds copies of
# the root manifest, lockfile, toolchain, every crates/*/Cargo.toml, seven crate
# sources, and the cap85-beacon record of the smart-account crate. It also
# holds .github, scripts/deploy, changelog.d, CHANGELOG.md, CONTRIBUTING.md,
# a page, and the skill.
# Each case copies that repository onto a branch. Scoped cases use main;
# base cases use the default base, and quick cases resolve no base.
#
# Planning cases compare the whole --list output with the expected gates.
# Execution cases run preflight.sh with logging stubs for the gate tools and
# scripts. Source-mode cases run the real skill source and archive commands on
# isolated files. Cargo, actionlint, and shellcheck do not run.
#
# The drift case checks the registry against the workflows. Every CI step
# that a registry entry names exists exactly once in its job and runs a
# command. Every step of a cited job that runs a command has a registry entry
# or a NOT_CARRIED entry. The case reads step names and run: keys only, never
# the commands.
#
# Usage: test-preflight.sh [--case <name> | --mutations [<control>]]
# Prints "preflight test: N of N passed" and exits 0, or lists each failed
# case with its output and exits 1. The mutation modes print "preflight
# mutation controls: N of N passed" or list each failed control the same way.
# Needs bash 3.2 or later and Python 3.11 or later.
set -euo pipefail

ROOT=$(cd "$(dirname "$0")/../.." && pwd -P)
SCRIPT_REL=.github/scripts/preflight.sh
tmp_root=${TMPDIR:-/tmp}
TMP=$(mktemp -d "${tmp_root%/}/test-preflight.XXXXXX")
TMP=$(cd "$TMP" && pwd -P)
DONE=0
trap 'rc=$?; rm -rf "$TMP"; [ "$rc" -ne 0 ] || [ "${DONE:-}" = 1 ] || rc=70; exit "$rc"' EXIT

# Git reads no global, system, or XDG configuration, and it commits with a
# placeholder identity, so the host's settings never reach a case.
export GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_NOSYSTEM=1 XDG_CONFIG_HOME="$TMP/xdg"
export GIT_AUTHOR_NAME="preflight self-test" GIT_AUTHOR_EMAIL=self-test@example.invalid
export GIT_COMMITTER_NAME="preflight self-test" GIT_COMMITTER_EMAIL=self-test@example.invalid

if ! python3 -c 'import sys; raise SystemExit(0 if sys.version_info >= (3, 11) else 1)'; then
  echo "test-preflight.sh needs python3 3.11 or later" >&2
  exit 1
fi
REAL_BASH=$(command -v bash)
REAL_PYTHON=$(python3 -c 'import sys; print(sys.executable)')
FIXTURE="$TMP/fixture"

CASES="changelog-fragments changelog-selection consolidation-base-quoting changelog-registry docs-only upstream-base origin-base synced-fork-base next-before-main-base local-next-base install-surface-doc deleted-install-surface-doc welcome-workflow release-workflow
release-rehearsal-workflow vendored-wasm-workflow unlisted-workflow yaml-workflow
triage-workflow triage-review-workflow triage-sweep-workflow
nextest-config ci-yml-only python-check-script run-evidence-script proof-matrix-only shell-check-script testnet-driver-script payment-evidence-script deploy-scripts deploy-scripts-run skill inbox-web enroll-web bridge-web one-crate sep43-through-mcp two-owners
target-specific-edge dev-dependency-edge optional-dependency-edge root-manifest lockfile toolchain
unowned-rust-path
wallet-manifest removed-member untracked-test-file fixture-markdown crate-sources-select-proof-matrix
committed-cross-scope-rename staged-rename-record spaces-and-an-apostrophe
full vendored contracts action-script invariants-helper release-build-scripts duplicate-triggers changed-self-test rebuild-wasm-script
publish-evidence-workflow publish-evidence-provenance publish-evidence-sums publish-evidence-fixture publish-evidence-jq
deleted-shell-script deleted-self-test unavailable-tool missing-pyyaml
exit-aggregation table gate-count-pinning bad-base missing-next-upstream-hint malformed-manifest unloadable-install-surface-check
the-preflight-itself preflight-self-test-run registry-completeness
drift drift-new-step drift-unnamed-step drift-removed-step drift-renamed-step
install-hint nextest-install-hint coverage-suppression coverage-unavailable coverage-nextest-unavailable coverage-written coverage-off-only-fails coverage-on-only-fails
release-shape-libudev remote-web remote-web-deleted remote-non-web
build-path build-workspace build-renamed target-build-path target-build-workspace target-build-renamed
quick-clean quick-dirty quick-list quick-full-conflict quick-base-conflict quick-base-main-conflict quick-full-first-conflict
feature-discipline-success feature-discipline-failure
skill-plugin skill-deleted skill-plugin-deleted skill-plugin-rename
skill-source-stale skill-source-cr skill-source-link skill-source-symlink skill-source-junk skill-source-dispatch
skill-source-missing skill-source-file skill-source-thumbs skill-source-macosx
skill-source-many-junk skill-archive-junk skill-archive-list-failed shell-exit-sentinels package-skill-script"
CASES+=" welcome-mutations changelog-invariants changelog-test-invariants production-helper install-helper results-helper helper-self-tests"
CASES+=" changelog-only-script"
CASES+=" sentinel-inputs serial-inputs take-inputs take-tools release-notes-inputs license-inputs"
CASES+=" no-suites-workspace no-suites-full no-suites-quick no-suites-libraries no-suites-features no-suites-no-library"
CASES+=" no-suites-usage no-suites-featureless drift-doctest"
CASES+=" crlf-python-output"

ALWAYS=(docs-style install-surface gate-tool-versions)
RUST=(fmt machete clippy rustdoc)
QUICK=(docs-style install-surface changelog feature-discipline fmt clippy rustdoc
  feature-on:clippy feature-on:doc)
# The scripts that preflight.sh executes by path; an execution case replaces
# them with logging stubs.
DIRECT_SCRIPTS=(package-skill.sh publish-crates.sh test-mpp-interop.sh test-publish-crates-check.sh
  test-sdk-v17-interop.sh)
# The tools of the controlled PATH; nothing else resolves there.
DRIVER_TOOLS=(git awk grep sed sort uniq mktemp dirname basename cat tr wc rm mkdir env)

# The --full --list output on a branch that changes only Markdown: every gate
# record, in registry order, as <id><TAB><command>.
EXPECTED_REGISTRY=$(
  cat <<'EOF'
docs-style	python3 .github/scripts/check-docs-style.py
install-surface	python3 .github/scripts/check-install-surface.py
gate-tool-versions	bash .github/scripts/check-gate-tool-versions.sh
changelog	python3 .github/scripts/changelog.py check
self-test:test-changelog.py	python3 .github/scripts/test-changelog.py
actionlint	actionlint
feature-discipline	python3 .github/scripts/check-feature-discipline.py
self-test:test-check-feature-discipline.py	python3 .github/scripts/test-check-feature-discipline.py --mutations
self-test:test-check-binary-marker.sh	bash .github/scripts/test-check-binary-marker.sh
self-test:test-release-checks.sh	bash .github/scripts/test-release-checks.sh
self-test:test-check-provenance.py	python3 .github/scripts/test-check-provenance.py --mutations
consolidation	python3 .github/scripts/check-consolidation.py base main
self-test:test-check-consolidation.py	python3 .github/scripts/test-check-consolidation.py --mutations
serial-order	python3 .github/scripts/check-serial-order.py
self-test:test-check-serial-order.py	python3 .github/scripts/test-check-serial-order.py
self-test:test-check-serial-order.py-mutations	python3 .github/scripts/test-check-serial-order.py --mutations
workflow-invariants	python3 .github/scripts/check-workflow-invariants.py
self-test:test-check-coverage.py	python3 .github/scripts/test-check-coverage.py
self-test:test-check-crates-exist.sh	bash .github/scripts/test-check-crates-exist.sh
self-test:test-install-packages.py	python3 .github/scripts/test-install-packages.py
self-test:test-check-production-surface.py	python3 .github/scripts/test-check-production-surface.py
self-test:test-check-test-results.py	python3 .github/scripts/test-check-test-results.py
self-test:test-check-test-results.py-mutations	python3 .github/scripts/test-check-test-results.py --mutations
self-test:test-check-docs-style.py	python3 .github/scripts/test-check-docs-style.py
self-test:test-check-docs-style.py-mutations	python3 .github/scripts/test-check-docs-style.py --mutations
self-test:test-check-gate-tool-versions.sh	bash .github/scripts/test-check-gate-tool-versions.sh
self-test:test-check-install-surface.py	python3 .github/scripts/test-check-install-surface.py
self-test:test-check-install-surface.py-mutations	python3 .github/scripts/test-check-install-surface.py --mutations
self-test:test-check-no-direct-sasignersetbaselined-emit.sh	bash .github/scripts/test-check-no-direct-sasignersetbaselined-emit.sh
self-test:test-check-proof-matrix.py	python3 .github/scripts/test-check-proof-matrix.py
self-test:test-check-ref-on-main.sh	bash .github/scripts/test-check-ref-on-main.sh
self-test:test-check-run-evidence.py	python3 .github/scripts/test-check-run-evidence.py --mutations
self-test:test-check-workflow-invariants.py	python3 .github/scripts/test-check-workflow-invariants.py
self-test:test-classify-docs-only.py	python3 .github/scripts/test-classify-docs-only.py
self-test:test-classify-self-tests.py	python3 .github/scripts/test-classify-self-tests.py
self-test:test-ci-result.py	python3 .github/scripts/test-ci-result.py
self-test:test-ci-result.py-mutations	python3 .github/scripts/test-ci-result.py --mutations
self-test:test-compare-crate-sums.py	python3 .github/scripts/test-compare-crate-sums.py
self-test:test-preflight.sh	bash .github/scripts/test-preflight.sh && bash .github/scripts/test-preflight.sh --mutations
self-test:test-licenses.py	python3 .github/scripts/test-licenses.py
self-test:test-release-notes.sh	bash .github/scripts/test-release-notes.sh
self-test:test-publish-crates-check.sh	.github/scripts/test-publish-crates-check.sh
self-test:test-publish-crates-verify.sh	bash .github/scripts/test-publish-crates-verify.sh
self-test:test-publish-release-evidence.py	python3 .github/scripts/test-publish-release-evidence.py --mutations
self-test:test-rebuild-vendored-wasm.sh	bash .github/scripts/test-rebuild-vendored-wasm.sh
self-test:test-rebuild-vendored-wasm.sh-mutations	bash .github/scripts/test-rebuild-vendored-wasm.sh --mutations
self-test:test-run-testnet-acceptance.sh	bash .github/scripts/test-run-testnet-acceptance.sh
self-test:test-sync-labels.py	python3 .github/scripts/test-sync-labels.py
self-test:test-shell-exit-sentinels.py	python3 .github/scripts/test-shell-exit-sentinels.py
self-test:test-take-workflow.py	python3 .github/scripts/test-take-workflow.py
self-test:test-take-workflow.py-mutations	python3 .github/scripts/test-take-workflow.py --mutations
self-test:test-triage-workflow.py	python3 .github/scripts/test-triage-workflow.py
self-test:test-validate-unsigned-archive.py	python3 .github/scripts/test-validate-unsigned-archive.py
self-test:test-welcome-workflow.py	python3 .github/scripts/test-welcome-workflow.py
self-test:test-welcome-workflow.py-mutations	python3 .github/scripts/test-welcome-workflow.py --mutations
shellcheck-release-notes	shellcheck -s bash .github/scripts/release/notes.sh .github/scripts/test-release-notes.sh
shellcheck-preflight	shellcheck -s bash .github/scripts/preflight.sh .github/scripts/test-preflight.sh
deploy-shellcheck	shellcheck -s bash scripts/deploy/bootstrap.sh scripts/deploy/mcp-launch scripts/deploy/cli-launch scripts/deploy/provision scripts/deploy/validate-macos.sh scripts/deploy/validate-linux.sh scripts/deploy/test-deploy.sh scripts/deploy/acl-check.sh scripts/deploy/validation-common.sh
deploy-harness	bash scripts/deploy/test-deploy.sh
skill-source	bash .github/scripts/package-skill.sh --check-source
package-skill	.github/scripts/package-skill.sh --check
vendored-tree-check	bash .github/scripts/rebuild-vendored-wasm.sh --check-tree --repo-root .
publish-check	.github/scripts/publish-crates.sh --check
baseline-gate	bash .github/scripts/check-no-direct-sasignersetbaselined-emit.sh
fmt	cargo fmt --all -- --check
clippy	cargo clippy --workspace --all-targets --no-default-features --features deploy-cli,live-platform-keyring,operator-enroll-browser-acceptance,test-helpers,test-hooks,test-loopback,testnet-acceptance,testnet-helpers,testnet-integration,verifier-registry,wiremock-helpers -- -D warnings
rustdoc	RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps --no-default-features --features deploy-cli,live-platform-keyring,operator-enroll-browser-acceptance,test-helpers,test-hooks,test-loopback,testnet-acceptance,testnet-helpers,testnet-integration,verifier-registry,wiremock-helpers
test	cargo test --workspace --no-default-features --features test-helpers,test-hooks,test-loopback,verifier-registry
doctest	cargo test --workspace --no-default-features --features test-helpers,test-hooks,test-loopback,verifier-registry --doc
proof-matrix	python3 .github/scripts/check-proof-matrix.py --configuration feature-off --workspace
feature-on:clippy	cargo clippy --workspace --all-targets --features mainnet-write,deploy-cli,live-platform-keyring,operator-enroll-browser-acceptance,test-helpers,test-hooks,test-loopback,testnet-acceptance,testnet-helpers,testnet-integration,verifier-registry,wiremock-helpers -- -D warnings
feature-on:doc	RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps --features mainnet-write,deploy-cli,live-platform-keyring,operator-enroll-browser-acceptance,test-helpers,test-hooks,test-loopback,testnet-acceptance,testnet-helpers,testnet-integration,verifier-registry,wiremock-helpers
feature-on:test	cargo test --workspace --features mainnet-write,test-helpers,test-hooks,test-loopback,verifier-registry
feature-on:doctest	cargo test --workspace --features mainnet-write,test-helpers,test-hooks,test-loopback,verifier-registry --doc
feature-on:network	cargo check -p stellar-agent-network --features mainnet-write
proof-matrix:feature-on	python3 .github/scripts/check-proof-matrix.py --configuration feature-on --workspace
release-shape	bash .github/scripts/release/check-host.sh
test-support-friendbot	cargo test -p stellar-agent-test-support --no-default-features --features testnet-helpers --lib
production-surface	python3 .github/scripts/check-production-surface.py
machete	cargo machete
deny	cargo deny check
coverage	cargo llvm-cov nextest --profile ci --workspace --no-default-features --features test-helpers,test-hooks,test-loopback,verifier-registry --json --summary-only --output-path cov-feature-off.json
coverage-floors	python3 .github/scripts/check-coverage.py cov-feature-off.json --configuration feature-off
coverage:feature-on	cargo llvm-cov nextest --profile ci --workspace --features mainnet-write,test-helpers,test-hooks,test-loopback,verifier-registry --json --summary-only --output-path cov-feature-on.json
coverage-floors:feature-on	python3 .github/scripts/check-coverage.py cov-feature-on.json --configuration feature-on
inbox-js	node --test crates/stellar-agent-approval-ui/src/web/app_shared.test.mjs crates/stellar-agent-webauthn-bridge/src/web/glue.test.mjs crates/stellar-agent-approval-remote/src/web/signed-login.test.mjs
mainnet-presence-js	node --test crates/stellar-agent-approval-ui/src/web/presence.test.mjs crates/stellar-agent-approval-ui/src/web/revoke.test.mjs
interop:mpp	.github/scripts/test-mpp-interop.sh
interop:sdk-v17	.github/scripts/test-sdk-v17-interop.sh
EOF
)

# The CI steps of the cited jobs that run a command but mirror no gate, as
# workflow, job, step name, and the reason the preflight does not run them.
NOT_CARRIED=$(
  cat <<'EOF'
ci.yml	deploy-scripts	Install the Linux ACL tools	installs Linux ACL tools on the runner
ci.yml	feature-on-clippy	Install libudev (Linux hidapi)	installs Linux system headers on the runner
ci.yml	feature-on-doc	Install libudev (Linux hidapi)	installs Linux system headers on the runner
ci.yml	feature-on-test	Free disk space	reclaims runner disk space
ci.yml	feature-on-test	Install libudev (Linux hidapi)	installs Linux system headers on the runner
ci.yml	feature-on-test-extra	Free disk space	reclaims runner disk space
ci.yml	feature-on-test-extra	Install libudev (Linux hidapi)	installs Linux system headers on the runner
ci.yml	feature-discipline	Fetch the locked graph	CI prepares the cache; local preflight uses cached locked dependencies
ci.yml	workflow-selftests	Set up the workflow self-tests	installs the hash-pinned PyYAML into a runner virtual environment
changelog.yml	changelog	Fetch main for changelog protection	CI supplies the remote ancestry
changelog.yml	changelog	Protect integration changelog	CI checks the pull request event SHAs
ci.yml	release-shape	Install libudev (Linux hidapi)	the row requires libudev instead of installing it
ci.yml	clippy	Install libudev (Linux hidapi)	installs Linux system headers on the runner
ci.yml	doc	Install libudev (Linux hidapi)	installs Linux system headers on the runner
ci.yml	test	Free disk space	reclaims runner disk space
ci.yml	test	Install libudev (Linux hidapi)	installs Linux system headers on the runner
ci.yml	test-extra	Free disk space	reclaims runner disk space
ci.yml	test-extra	Install libudev (Linux hidapi)	installs Linux system headers on the runner
ci.yml	test-extra	Verify that protected testnet pays once after separate consent	the acceptance feature builds in CI only
ci.yml	test-extra	Check each test-support feature set	the per-feature compile matrix runs in CI only
ci.yml	mpp-interop	Enable Corepack	activates Corepack on the runner
ci.yml	sdk-v17-interop	Enable Corepack	activates Corepack on the runner
coverage.yml	coverage-off	Free disk space	reclaims runner disk space
coverage.yml	coverage-off	Install libudev (Linux hidapi)	installs Linux system headers on the runner
coverage.yml	coverage-off	Report disk use after measurement	prints the runner's free space and raw profile volume
coverage.yml	coverage-on	Free disk space	reclaims runner disk space
coverage.yml	coverage-on	Install libudev (Linux hidapi)	installs Linux system headers on the runner
coverage.yml	coverage-on	Report disk use after measurement	prints the runner's free space and raw profile volume
coverage.yml	coverage	Check both measurements	reads the results of the two measurement jobs
coverage.yml	coverage	Reject a cancelled run before the floors	fails a cancelled CI run
coverage.yml	coverage	Reject a cancelled run after the floors	fails a cancelled CI run
install-surface.yml	install-surface	Self-test Python checks on Python 3.11	repeats the Python self-tests on a second interpreter
install-surface.yml	install-surface	Select self-tests	CI event selection; local preflight retains its self-tests outside --quick
install-surface.yml	install-surface	Install actionlint	installs a gate tool on the runner
vendored-wasm.yml	check	Decide whether the change needs a rebuild	decides whether the CI rebuild jobs run
EOF
)
RUSTDOC_PREFIX='RUSTDOCFLAGS="-D warnings" '

fail() {
  echo "$*" >&2
  exit 1
}

# Prints the expected --list row of gate $1.
registry_row() {
  local row
  row=$(printf '%s\n' "$EXPECTED_REGISTRY" | awk -F '\t' -v id="$1" '$1 == id')
  if [ -z "$row" ]; then
    fail "no expected row for gate $1"
  fi
  printf '%s\n' "$row"
}

# Prints the expected --list output: one row per argument, each a gate id of
# EXPECTED_REGISTRY or "<id>=<command>" for a computed command.
expected_rows() {
  local argument
  for argument in "$@"; do
    case "$argument" in
      *=*) printf '%s\t%s\n' "${argument%%=*}" "${argument#*=}" ;;
      *) registry_row "$argument" ;;
    esac
  done
}

build_fixture() {
  local dir=$1 manifest file
  mkdir -p "$dir"
  cp "$ROOT/Cargo.toml" "$dir/Cargo.toml"
  for manifest in "$ROOT"/crates/*/Cargo.toml; do
    file=${manifest#"$ROOT"/}
    mkdir -p "$dir/$(dirname "$file")"
    cp "$manifest" "$dir/$file"
  done
  for file in Cargo.lock rust-toolchain.toml \
    crates/stellar-agent-smart-account/vendor/cap85-beacon/v0.1.0/REFERENCE.md \
    crates/stellar-agent-sep7/src/lib.rs crates/stellar-agent-sep5/src/lib.rs \
    crates/stellar-agent-windows-identity/src/lib.rs crates/stellar-agent-test-support/src/lib.rs \
    crates/stellar-agent-mpp/src/lib.rs crates/stellar-agent-x402/src/lib.rs \
    crates/stellar-agent-network/src/clock.rs \
    CHANGELOG.md CONTRIBUTING.md skills/stellar-agent-wallet/SKILL.md; do
    mkdir -p "$dir/$(dirname "$file")"
    cp "$ROOT/$file" "$dir/$file"
  done
  mkdir -p "$dir/docs"
  printf '# Guide\n' >"$dir/docs/guide.md"
  cp -R "$ROOT/.github" "$dir/.github"
  cp -R "$ROOT/changelog.d" "$dir/changelog.d"
  mkdir -p "$dir/scripts"
  cp -R "$ROOT/scripts/deploy" "$dir/scripts/deploy"
  if [ -n "${2:-}" ]; then
    apply_mutation "$2" "$dir/.github/scripts/preflight.sh"
    bash -n "$dir/.github/scripts/preflight.sh"
  fi
  (cd "$dir" && git init -q -b main && git add -A && git commit -q -m fixture)
  mkdir -p "$dir/crates/stellar-agent-webauthn-bridge/src/web/vendor"
  mkdir -p "$dir/contracts/cap85-beacon/src" "$dir/crates/stellar-agent-sep7/tests"
}

# Fails unless the fixture holds the member manifests and the dependency
# shapes that the package cases read.
assert_fixture_complete() {
  python3 - "$1" <<'PY'
import pathlib
import sys
import tomllib

root = pathlib.Path(sys.argv[1])
problems = []
manifests = sorted(root.glob("crates/*/Cargo.toml"))
if len(manifests) != 37:
    problems.append(f"{len(manifests)} member manifests, expected 37")
top = tomllib.loads((root / "Cargo.toml").read_text())
for member in top["workspace"]["members"]:
    if not (root / member / "Cargo.toml").is_file():
        problems.append(f"no manifest for member {member}")
mcp = tomllib.loads((root / "crates/stellar-agent-mcp/Cargo.toml").read_text())
if mcp.get("dependencies", {}).get("stellar-agent-sep7", {}).get("workspace") is not True:
    problems.append("the MCP manifest does not inherit stellar-agent-sep7")
if "path" not in top["workspace"].get("dependencies", {}).get("stellar-agent-sep7", {}):
    problems.append("[workspace.dependencies] holds no stellar-agent-sep7 path")
core = tomllib.loads((root / "crates/stellar-agent-core/Cargo.toml").read_text())
windows = core.get("target", {}).get('cfg(target_os = "windows")', {}).get("dependencies", {})
if "stellar-agent-windows-identity" not in windows:
    problems.append("the core manifest has no Windows target table with stellar-agent-windows-identity")
acceptance = tomllib.loads((root / "crates/stellar-agent-smart-account-acceptance/Cargo.toml").read_text())
sep48 = acceptance.get("dependencies", {}).get("stellar-agent-sep48", {})
if sep48.get("optional") is not True or sep48.get("workspace") is not True:
    problems.append("the acceptance manifest has no optional inherited stellar-agent-sep48 dependency")
for problem in problems:
    print(f"fixture incomplete: {problem}", file=sys.stderr)
raise SystemExit(1 if problems else 0)
PY
}

# Sets the paths of case $1: CASE_DIR, the fixture copy; STATE, the call log
# and status file of its shims; BIN, its controlled PATH directory.
set_case_paths() {
  local root=${MUTATION_CASE_ROOT:-$TMP/cases}
  CASE_DIR="$root/$1"
  STATE="$root/$1.state"
  BIN="$root/$1.bin"
}

# Copies fixture $1 to the case directory and enters it.
copy_fixture() {
  set_case_paths "$CASE_NAME"
  cp -R "$1" "$CASE_DIR"
  cd "$CASE_DIR"
}

# Starts a planning case on a new branch of a fixture copy.
start_case() {
  copy_fixture "$FIXTURE"
  git checkout -q -b case
}

# Fails unless each path differs from main as a committed, staged, unstaged,
# or untracked change.
assert_changed() {
  local path
  for path in "$@"; do
    if git diff --quiet main -- "$path" && [ -z "$(git ls-files --others -- "$path")" ]; then
      fail "the fixture change did not modify $path"
    fi
  done
}

# Appends a line to each path and fails unless the change reached Git.
edit() {
  local path
  for path in "$@"; do
    printf '\n# preflight self-test edit\n' >>"$path"
  done
  assert_changed "$@"
}

# Runs preflight.sh --list --base main. With --default-base <ref> as the
# first arguments, it requires that resolve_base picks <ref> and runs --list
# without --base. Accepts --full, then --no-suites, next, and requires exit 0,
# empty stderr, and exactly the gate rows the remaining arguments name (see
# expected_rows).
expect_list() {
  local rc=0 flags=(--list --base main) base=main on_test=feature-on:test
  if [ "${1-}" = --default-base ]; then
    flags=(--list)
    # shellcheck disable=SC2016 # The inner shell expands its own variables.
    base=$("$REAL_BASH" -c '. "$1"; BASE=""; resolve_base; printf "%s\n" "$BASE"' base "$SCRIPT_REL")
    [ "$base" = "$2" ] || fail "the default base is $base, expected $2"
    shift 2
  fi
  if [ "${1-}" = --full ]; then
    flags+=(--full)
    shift
  fi
  if [ "${1-}" = --no-suites ]; then
    flags+=(--no-suites)
    on_test=feature-on:doctest
    shift
  fi
  local extra=() argument
  case "$CASE_NAME" in
    ci-yml-only | release-workflow | release-rehearsal-workflow | publish-evidence-workflow)
      extra+=(self-test:test-install-packages.py) ;;
  esac
  case "$CASE_NAME" in
    ci-yml-only | release-rehearsal-workflow) extra+=(self-test:test-check-test-results.py self-test:test-check-test-results.py-mutations) ;;
  esac
  case "$CASE_NAME" in
    build-path | build-workspace | build-renamed | target-build-path | target-build-workspace | target-build-renamed | one-crate | sep43-through-mcp | two-owners | target-specific-edge | dev-dependency-edge | optional-dependency-edge | root-manifest | lockfile | unowned-rust-path | wallet-manifest | removed-member | untracked-test-file | crate-sources-select-proof-matrix | staged-rename-record | no-suites-libraries | no-suites-features | no-suites-featureless | no-suites-no-library)
      extra+=(feature-discipline self-test:test-check-feature-discipline.py consolidation serial-order) ;;
    welcome-workflow | release-workflow | release-rehearsal-workflow | vendored-wasm-workflow | triage-workflow | triage-review-workflow | triage-sweep-workflow | ci-yml-only | python-check-script | run-evidence-script | proof-matrix-only | shell-check-script | spaces-and-an-apostrophe | action-script | invariants-helper | release-build-scripts | duplicate-triggers | changed-self-test | rebuild-wasm-script | deleted-shell-script | deleted-self-test | the-preflight-itself)
      extra+=(feature-discipline self-test:test-check-feature-discipline.py consolidation self-test:test-check-consolidation.py serial-order self-test:test-check-serial-order.py self-test:test-check-serial-order.py-mutations)
      ;;
  esac
  for argument in "$@"; do
    if [ "$argument" = clippy ]; then
      extra+=(feature-on:clippy feature-on:doc "$on_test" feature-on:network)
    fi
  done
  expected_rows "$@" ${extra[@]+"${extra[@]}"} >"$CASE_DIR.unordered"
  printf '%s\n' "$EXPECTED_REGISTRY" >"$CASE_DIR.registry"
  awk -F '\t' 'FILENAME == ARGV[1] { rows[$1]=$0; next } $1 in rows { print rows[$1]; delete rows[$1] }
    $1 == "shellcheck-preflight" && "shellcheck-changed" in rows {
      print rows["shellcheck-changed"]; delete rows["shellcheck-changed"]
    }' \
    "$CASE_DIR.unordered" "$CASE_DIR.registry" >"$CASE_DIR.expected"
  "$REAL_BASH" "$SCRIPT_REL" "${flags[@]}" >"$CASE_DIR.actual" 2>"$CASE_DIR.stderr" || rc=$?
  if [ "$rc" -ne 0 ] || [ -s "$CASE_DIR.stderr" ]; then
    cat "$CASE_DIR.stderr" >&2
    fail "preflight.sh ${flags[*]} exited $rc"
  fi
  if ! diff -u "$CASE_DIR.expected" "$CASE_DIR.actual" >&2; then
    fail "the list differs from the expected gates with base $base"
  fi
}

# Prints "<packages>|<features>" for changed paths $@. The packages are the
# members that own a path, in path order, then the members that depend on an
# owner directly through any dependency table, sorted. The features are the
# offline test features that a selected package declares. It reads the case
# manifests apart from the planner of preflight.sh.
computed_packages() {
  python3 - "$CASE_DIR" "$@" <<'PY'
import pathlib
import posixpath
import sys
import tomllib

root = pathlib.Path(sys.argv[1])
changed = sorted(sys.argv[2:])
workspace = tomllib.loads((root / "Cargo.toml").read_text())["workspace"]
shared = workspace.get("dependencies", {})
manifests = {}
for directory in workspace["members"]:
    path = root / directory / "Cargo.toml"
    if path.is_file():
        manifests[directory] = tomllib.loads(path.read_text())


def uses(directory, manifest):
    tables = [manifest.get(kind, {}) for kind in ("dependencies", "dev-dependencies", "build-dependencies")]
    for target in manifest.get("target", {}).values():
        tables += [target.get(kind, {}) for kind in ("dependencies", "dev-dependencies", "build-dependencies")]
    found = set()
    for table in tables:
        for key, spec in table.items():
            if isinstance(spec, dict) and "path" in spec:
                found.add(posixpath.normpath(posixpath.join(directory, spec["path"])))
            elif isinstance(spec, dict) and spec.get("workspace") and "path" in shared.get(key, {}):
                found.add(posixpath.normpath(shared[key]["path"]))
    return found


owners = []
for path in changed:
    for directory in manifests:
        if path.startswith(directory + "/") and directory not in owners:
            owners.append(directory)
name = {directory: manifest["package"]["name"] for directory, manifest in manifests.items()}
dependents = sorted(
    name[directory]
    for directory, manifest in manifests.items()
    if directory not in owners and uses(directory, manifest) & set(owners)
)
selection = [name[directory] for directory in owners] + dependents
# The MCP tests run the CLI executable, so the MCP package brings the CLI.
if "stellar-agent-mcp" in selection and "stellar-agent-cli" not in selection:
    selection.append("stellar-agent-cli")
declared = set()
for directory, manifest in manifests.items():
    if name[directory] in selection:
        declared.update(manifest.get("features", {}))
wanted = ["test-helpers", "test-hooks", "test-loopback", "verifier-registry"]
print(" ".join(selection) + "|" + ",".join(feature for feature in wanted if feature in declared))
PY
}

# Fails unless the computed packages for changed paths $3... are the pinned
# packages $1 with the feature subset $2. Sets PACKAGE_GATES to explicit
# clippy, rustdoc, and test commands built from that pinned selection.
pin_packages() {
  local packages=$1 features=$2 computed package list operands="" test_command
  shift 2
  computed=$(computed_packages "$@")
  if [ "$computed" != "$packages|$features" ]; then
    fail "computed '$computed', pinned '$packages|$features'"
  fi
  read -r -a list <<<"$packages"
  for package in "${list[@]}"; do
    operands="$operands -p $package"
  done
  test_command="cargo test$operands --no-default-features"
  if [ -n "$features" ]; then
    test_command="$test_command --features $features"
  fi
  local declared on_declared all_args="" on_args="" on_test="cargo test$operands${features:+ --features $features}"
  declared=$(python3 - "$packages" <<'PYDECLARED'
import pathlib, sys, tomllib
selected = sys.argv[1].split()
keys = set()
for path in pathlib.Path("crates").glob("*/Cargo.toml"):
    manifest = tomllib.loads(path.read_text())
    if manifest["package"]["name"] in selected:
        keys.update(manifest.get("features", {}))
print(",".join(sorted(keys - {"default", "mainnet-write"})))
print("mainnet-write" if "mainnet-write" in keys else "")
PYDECLARED
  )
  on_declared=$(printf '%s\n' "$declared" | tail -n 1)
  declared=$(printf '%s\n' "$declared" | head -n 1)
  [ -z "$declared" ] || all_args=" --features $declared"
  if [ "$on_declared" = mainnet-write ]; then
    on_args=" --features mainnet-write${declared:+,$declared}"
    on_test="cargo test$operands --features mainnet-write${features:+,$features}"
  else
    on_args=$all_args
  fi
  PACKAGE_GATES=(fmt machete "clippy=cargo clippy$operands --all-targets --no-default-features$all_args -- -D warnings"
    "rustdoc=${RUSTDOC_PREFIX}cargo doc --no-deps$operands --no-default-features$all_args" "test=$test_command"
    "feature-on:clippy=cargo clippy$operands --all-targets$on_args -- -D warnings"
    "feature-on:doc=${RUSTDOC_PREFIX}cargo doc --no-deps$operands$on_args" "feature-on:test=$on_test"
    feature-on:network)
}

# Sets SUITE_FREE_GATES to PACKAGE_GATES without its test and feature-on:test
# rows.
suite_free_gates() {
  local gate
  SUITE_FREE_GATES=()
  for gate in "${PACKAGE_GATES[@]}"; do
    case "$gate" in
      test=* | feature-on:test=*) ;;
      *) SUITE_FREE_GATES+=("$gate") ;;
    esac
  done
}

# Prints the .github/scripts/ and scripts/deploy/ paths that
# EXPECTED_REGISTRY runs with interpreter $1, one per line.
registry_scripts() {
  printf '%s\n' "$EXPECTED_REGISTRY" | awk -F '\t' -v interpreter="$1" '
    split($2, words, " ") >= 2 && words[1] == interpreter && words[2] ~ /^(\.github\/scripts|scripts\/deploy)\// { print words[2] }
  '
}

# Writes an executable shim or stub $1 that appends its name $2 and its
# arguments to the case call log. Each argument is logged as "ARG <bytes>:"
# and its exact bytes, so an argument cannot forge a log line. Kind $3
# decides the rest.
#   python  Runs the real python3 for a planner block (-) and for the
#           version probe of preflight.sh. The PyYAML probe exits the
#           configured status of "import yaml", so the case, never the host,
#           decides whether PyYAML is present. For a script that
#           EXPECTED_REGISTRY runs with python3, it exits the configured
#           status. Any other call logs UNEXPECTED and exits 97.
#   bash    For a script that EXPECTED_REGISTRY runs with bash, it exits the
#           configured status, of "<script> --mutations" when that is the
#           second argument. It never runs that script, so no case starts
#           the real test-preflight.sh. Any other call runs the real bash.
#   cargo   Exits the configured status of "cargo <subcommand>", or of
#           "cargo <subcommand> --version" for that probe. A passing
#           llvm-cov run writes the file its --output-path names.
#   plain   Exits the configured status of its name.
# A configured status is a "<key>=<status>" line of the case status file.
# The python and bash shims key it by the script path. The default is 0.
write_shim() {
  local file=$1 name=$2 kind=$3 gates=""
  case "$kind" in
    python) gates=$(registry_scripts python3) ;;
    bash) gates=$(registry_scripts bash) ;;
  esac
  {
    printf '#!%s\n' "$REAL_BASH"
    printf 'STATE=%q\nNAME=%q\nREAL_BASH=%q\nREAL_PYTHON=%q\nGATES=%q\n' \
      "$STATE" "$name" "$REAL_BASH" "$REAL_PYTHON" "$gates"
    cat <<'SHIM'
log_call() {
  local LC_ALL=C argument
  {
    printf 'CALL %s\n' "$NAME"
    for argument in "$@"; do
      printf 'ARG %d:%s\n' "${#argument}" "$argument"
    done
  } >>"$STATE/calls.log"
}
status_of() {
  local line
  while IFS= read -r line; do
    if [ "${line%%=*}" = "$1" ]; then
      echo "${line#*=}"
      return 0
    fi
  done <"$STATE/status"
  echo 0
}
is_gate() {
  case $'\n'"$GATES"$'\n' in
    *$'\n'"$1"$'\n'*) return 0 ;;
  esac
  return 1
}
log_call "$@"
SHIM
    case "$kind" in
      python)
        cat <<'SHIM'
case "${1-}" in
  -) exec "$REAL_PYTHON" "$@" ;;
  -c)
    case "${2-}" in
      'import sys; raise SystemExit(0 if sys.version_info >= (3, 11) else 1)')
        exec "$REAL_PYTHON" "$@"
        ;;
      'import yaml')
        exit "$(status_of "import yaml")"
        ;;
    esac
    ;;
  *)
    if is_gate "${1-}"; then
      if [ "${2-}" = --mutations ]; then
        exit "$(status_of "$1 --mutations")"
      fi
      exit "$(status_of "$1")"
    fi
    ;;
esac
echo UNEXPECTED >>"$STATE/calls.log"
exit 97
SHIM
        ;;
      bash)
        cat <<'SHIM'
if is_gate "${1-}"; then
  if [ "${2-}" = --mutations ]; then
    exit "$(status_of "$1 --mutations")"
  fi
  exit "$(status_of "$1")"
fi
exec "$REAL_BASH" "$@"
SHIM
        ;;
      cargo)
        cat <<'SHIM'
key="cargo ${1-}"
if [ "${2-}" = --version ]; then
  key="$key --version"
fi
status=$(status_of "$key")
if [ "${1-}" = llvm-cov ] && [ "${2-}" != --version ] && [ "$status" = 0 ]; then
  case "$*" in
    *cov-feature-on.json*) status=$(status_of "cargo llvm-cov:feature-on") ;;
    *cov-feature-off.json*) status=$(status_of "cargo llvm-cov:feature-off") ;;
  esac
fi
if [ "${1-}" = llvm-cov ] && [ "$status" = 0 ]; then
  previous=""
  for argument in "$@"; do
    if [ "$previous" = --output-path ]; then
      printf '{"written by": "the cargo shim"}\n' >"$argument"
    fi
    previous=$argument
  done
fi
exit "$status"
SHIM
        ;;
      plain)
        cat <<'SHIM'
exit "$(status_of "$NAME")"
SHIM
        ;;
    esac
  } >"$file"
  chmod +x "$file"
}

# Starts an execution case. Its fixture copy commits logging stubs on main
# for the scripts that preflight.sh executes by path, then checks out a new
# branch. BIN, the controlled PATH directory, holds the driver tools and the
# python3 and bash shims. Each case adds the other shims it needs.
start_run_case() {
  local script tool path
  copy_fixture "$FIXTURE"
  mkdir -p "$STATE" "$BIN"
  : >"$STATE/calls.log"
  : >"$STATE/status"
  for script in "${DIRECT_SCRIPTS[@]}"; do
    write_shim ".github/scripts/$script" ".github/scripts/$script" plain
  done
  git commit -q -am "logging stubs"
  git checkout -q -b case
  for tool in "${DRIVER_TOOLS[@]}"; do
    path=$(command -v "$tool")
    case "$path" in
      /*) ln -s "$path" "$BIN/$tool" ;;
      *) fail "$tool does not resolve to a file" ;;
    esac
  done
  write_shim "$BIN/python3" python3 python
  write_shim "$BIN/bash" bash bash
}

# Runs preflight.sh in the case directory on the controlled PATH. The
# combined output goes to $CASE_DIR.out and the exit code to RUN_RC.
run_preflight() {
  local base=(--base main)
  if [ "${1:-}" = --quick ]; then
    base=()
  fi
  RUN_RC=0
  PATH="$BIN" "$REAL_BASH" "$SCRIPT_REL" ${base[@]+"${base[@]}"} "$@" >"$CASE_DIR.out" 2>&1 || RUN_RC=$?
}

# A call record is the JSON array of a call's name and arguments, on one
# line. JSON escapes every control character, and the array keeps each
# argument whole, so equal records mean equal argument vectors.

# Prints its arguments as one call record.
argv_record() {
  python3 -c 'import json, sys; print(json.dumps(sys.argv[1:]))' "$@"
}

# Prints one call record per command on standard input. The words are split
# at blanks, since the expected commands hold no quotes.
command_records() {
  python3 -c 'import json, sys; [print(json.dumps(line.split())) for line in sys.stdin.read().splitlines()]'
}

# Prints command $1 as one call record.
command_record() {
  printf '%s\n' "$1" | command_records
}

# Writes the call log to $CASE_DIR.calls as call records, one per line,
# without the python3 planner blocks and probes. An UNEXPECTED marker of the
# python3 shim becomes the line "UNEXPECTED". A log line outside the format
# fails the case.
record_gate_calls() {
  python3 - "$STATE/calls.log" >"$CASE_DIR.calls" <<'PY' || fail "the call log is malformed"
import json
import sys

data = open(sys.argv[1], "rb").read()
call = None


def finish():
    if call is not None and not (call[0] == "python3" and call[1:2] in (["-"], ["-c"])):
        print(json.dumps(call))


position = 0
while position < len(data):
    end = data.index(b"\n", position)
    line = data[position:end]
    if line.startswith(b"CALL "):
        finish()
        call = [line[5:].decode("utf-8", "surrogateescape")]
        position = end + 1
    elif line.startswith(b"ARG ") and call is not None:
        colon = data.index(b":", position)
        size = int(data[position + 4:colon])
        start = colon + 1
        if data[start + size:start + size + 1] != b"\n":
            raise SystemExit(f"malformed argument at byte {position}")
        call.append(data[start:start + size].decode("utf-8", "surrogateescape"))
        position = start + size + 1
    elif line == b"UNEXPECTED":
        finish()
        call = None
        print("UNEXPECTED")
        position = end + 1
    else:
        raise SystemExit(f"malformed call log line at byte {position}")
finish()
PY
}

# Fails unless the gates ran exactly as the arguments list them, in order.
# Each argument is a command; calls compare as argument vectors.
expect_calls() {
  record_gate_calls
  printf '%s\n' "$@" | command_records >"$CASE_DIR.expected-calls"
  if ! cmp -s "$CASE_DIR.expected-calls" "$CASE_DIR.calls"; then
    diff -u "$CASE_DIR.expected-calls" "$CASE_DIR.calls" >&2
    fail "the gates ran differently"
  fi
}

# Rejects unexpected Python invocations and cargo metadata calls. Other calls
# must match an expected registry command, a Cargo requirement probe, or an
# extra call supplied by the case. Registry commands omit their environment
# prefix, and each part of a command chained with && is one expected command.
# Calls compare as call records, and each extra call is an argv_record line.
assert_clean_calls() {
  local id command
  record_gate_calls
  if grep -qx UNEXPECTED "$CASE_DIR.calls"; then
    fail "python3 ran outside the planner blocks, the probes, and the gates"
  fi
  if grep -qF '["cargo", "metadata"' "$CASE_DIR.calls"; then
    fail "cargo metadata ran"
  fi
  {
    {
      while IFS=$'\t' read -r id command; do
        if { [ "$id" = rustdoc ] || [ "$id" = feature-on:doc ]; }; then
          command=${command#"$RUSTDOC_PREFIX"}
        fi
        printf '%s\n' "${command// && /$'\n'}"
      done <<<"$EXPECTED_REGISTRY"
      printf '%s\n' "cargo llvm-cov --version" "cargo nextest --version" "cargo machete --version" "cargo deny --version"
    } | command_records
    if [ "$#" -gt 0 ]; then
      printf '%s\n' "$@"
    fi
  } >"$CASE_DIR.allowed-calls"
  if grep -vxF -f "$CASE_DIR.allowed-calls" "$CASE_DIR.calls" >"$CASE_DIR.stray-calls"; then
    cat "$CASE_DIR.stray-calls" >&2
    fail "the run made calls outside the expected registry"
  fi
}

# Fails unless the run output holds line $1.
expect_line() {
  if ! grep -qxF -- "$1" "$CASE_DIR.out"; then
    cat "$CASE_DIR.out" >&2
    fail "the run printed no line '$1'"
  fi
}

# Fails unless the run exited $1 and its last line is $2.
expect_end() {
  if [ "$RUN_RC" -ne "$1" ] || [ "$(tail -n 1 "$CASE_DIR.out")" != "$2" ]; then
    cat "$CASE_DIR.out" >&2
    fail "the run exited $RUN_RC, expected $1 with the last line '$2'"
  fi
}

# Prints the table rows and the summary line of run output $1: the lines
# after the last RC= line, without blank lines.
table_lines() {
  awk '/^RC=/ { n = 0; next } NF { rows[++n] = $0 } END { for (i = 1; i <= n; i++) print rows[i] }' "$1"
}

# Prints the Node version that the fixture's ci.yml sets up.
fixture_node_version() {
  awk '$1 == "node-version:" { print $2; exit }' .github/workflows/ci.yml
}

# Prints install_hint $1 of the case's preflight.sh, sourced.
hint_of() {
  # shellcheck disable=SC2016 # The inner shell expands its own arguments.
  "$REAL_BASH" -c '. "$1" && install_hint "$2"' hint "$SCRIPT_REL" "$1"
}

# Fails unless the test-* files in .github/scripts/ of directory $1 equal the
# paths that preflight.sh registers: each self-test record and each interop
# script.
check_registry_completeness() {
  local dir=$1 file
  (cd "$dir" && "$REAL_BASH" "$SCRIPT_REL" --full --list --base main) >"$dir.list" || return 1
  awk -F '\t' '
    $1 ~ /^self-test:/ {
      suffix = substr($1, 11)
      sub(/-mutations$/, "", suffix)
      print ".github/scripts/" suffix
    }
    $1 ~ /^interop:/ { print $2 }
  ' "$dir.list" | sort -u >"$dir.registered"
  for file in "$dir"/.github/scripts/test-*; do
    if [ -f "$file" ]; then
      printf '%s\n' "${file#"$dir"/}"
    fi
  done | sort >"$dir.present"
  diff -u "$dir.registered" "$dir.present" >&2
}

# Prints one line per step of job $2 in workflow file $1, as
# <line><TAB><runs><TAB><name>. A step is an item of the job's steps:
# sequence. runs is 1 when the step has a run: key at its key indentation,
# and name is its name: value or empty. Exits 1 when the file has no such
# job.
workflow_steps() {
  awk -v job="$2" '
    function indent_of(text) {
      match(text, /^ */)
      return RLENGTH
    }
    function flush() {
      if (step_line) printf "%d\t%d\t%s\n", step_line, step_runs, step_name
      step_line = 0
      step_runs = 0
      step_name = ""
    }
    function take(key, value, quote) {
      if (key ~ /^name:/) {
        value = key
        sub(/^name:[ \t]*/, "", value)
        sub(/[ \t]+#.*$/, "", value)
        quote = substr(value, 1, 1)
        if (length(value) > 1 && (quote == "\"" || quote == sprintf("%c", 39)) && substr(value, length(value)) == quote) {
          value = substr(value, 2, length(value) - 2)
        }
        step_name = value
      } else if (key ~ /^run:/) {
        step_runs = 1
      }
    }
    BEGIN { job_indent = -1 }
    {
      line = $0
      sub(/\r$/, "", line)
      if (line ~ /^[ \t]*$/ || line ~ /^[ \t]*#/) next
      indent = indent_of(line)
      text = substr(line, indent + 1)
      if (indent == 0) {
        flush()
        in_jobs = (text ~ /^jobs:[ \t]*$/)
        in_target = 0
        next
      }
      if (!in_jobs) next
      if (job_indent < 0) job_indent = indent
      if (indent == job_indent) {
        flush()
        in_target = (text == job ":")
        if (in_target) found = 1
        in_steps = 0
        item_indent = -1
        next
      }
      if (!in_target) next
      if (!in_steps) {
        if (text ~ /^steps:[ \t]*$/) {
          in_steps = 1
          steps_indent = indent
        }
        next
      }
      if (indent < steps_indent || (indent == steps_indent && text !~ /^- /)) {
        flush()
        in_steps = 0
        next
      }
      if (text ~ /^- / && (item_indent < 0 || indent == item_indent)) {
        flush()
        item_indent = indent
        step_line = FNR
        rest = substr(text, 2)
        sub(/^ +/, "", rest)
        key_indent = indent + length(text) - length(rest)
        take(rest)
        next
      }
      if (indent == key_indent) take(text)
    }
    END {
      flush()
      exit found ? 0 : 1
    }
  ' "$1"
}

# Checks the registry of the preflight.sh in directory $1 against the
# workflows there. Each problem prints one line that names the workflow, the
# job, and the step. Returns 1 when there is a problem.
check_drift() {
  local dir=$1 status=0 workflow job
  {
    # shellcheck disable=SC2016 # The inner shell expands its own argument.
    (cd "$dir" && "$REAL_BASH" -c '. "$1" && registry_records' records "$SCRIPT_REL") |
      awk -F '\t' '$4 != "-" { print $4 "\t" $5 "\t" $6 "\tregistry entry " $1 }'
    printf '%s\n' "$NOT_CARRIED" | awk -F '\t' '{ print $1 "\t" $2 "\t" $3 "\tthe not-carried list" }'
  } >"$dir.citations"
  while IFS=$'\t' read -r workflow job; do
    if [ ! -f "$dir/.github/workflows/$workflow" ]; then
      echo "drift: no workflow $workflow" >&2
      status=1
      continue
    fi
    if ! workflow_steps "$dir/.github/workflows/$workflow" "$job" >"$dir.steps"; then
      echo "drift: $workflow has no job $job" >&2
      status=1
      continue
    fi
    awk -F '\t' -v wf="$workflow" -v job="$job" '
      FILENAME == ARGV[1] {
        if ($1 != wf || $2 != job) next
        if (!($3 in owner)) {
          names[++cited] = $3
          owner[$3] = $4
        } else if ((owner[$3] ~ /^registry/) != ($4 ~ /^registry/)) {
          printf "drift: %s job %s: step \047%s\047 is in the registry and in the not-carried list\n", wf, job, $3
          bad = 1
        }
        next
      }
      {
        if ($2 == 1) runs++
        if ($3 != "") {
          seen[$3]++
          step_runs[$3] = $2
        }
        if ($2 == 1 && $3 == "") {
          printf "drift: %s job %s: the step at line %d runs a command and has no name\n", wf, job, $1
          bad = 1
        } else if ($2 == 1 && !($3 in owner)) {
          printf "drift: %s job %s: step \047%s\047 runs a command without a registry entry\n", wf, job, $3
          bad = 1
        }
      }
      END {
        for (i = 1; i <= cited; i++) {
          name = names[i]
          if (!(name in seen)) {
            printf "drift: %s job %s: no step \047%s\047 (%s)\n", wf, job, name, owner[name]
            bad = 1
          } else if (seen[name] > 1) {
            printf "drift: %s job %s: %d steps named \047%s\047, expected one\n", wf, job, seen[name], name
            bad = 1
          } else if (!step_runs[name]) {
            printf "drift: %s job %s: step \047%s\047 runs no command (%s)\n", wf, job, name, owner[name]
            bad = 1
          }
        }
        if (runs != cited) {
          printf "drift: %s job %s: %d steps run a command, and the registry and the not-carried list name %d\n", wf, job, runs, cited
          bad = 1
        }
        exit bad
      }
    ' "$dir.citations" "$dir.steps" >&2 || status=1
  done < <(cut -f 1,2 "$dir.citations" | sort -u)
  return "$status"
}

# Replaces the one line of file $1 that equals $2 with the lines $3...; no
# further argument deletes the line.
replace_line() {
  local file=$1 old=$2
  shift 2
  if [ "$(grep -cxF -- "$old" "$file")" -ne 1 ]; then
    fail "$file holds no single line '$old'"
  fi
  printf '%s\n' "$@" >"$file.lines"
  awk -v old="$old" -v lines="$file.lines" -v count="$#" '
    $0 == old {
      if (count > 0) while ((getline line < lines) > 0) print line
      next
    }
    { print }
  ' "$file" >"$file.new"
  mv "$file.new" "$file"
  rm "$file.lines"
}

# Fails unless the drift check fails in directory $1 and prints every line
# $2... as a whole line.
expect_drift() {
  local dir=$1 message
  shift
  if check_drift "$dir" 2>"$dir.drift"; then
    fail "the drift check passed"
  fi
  for message in "$@"; do
    if ! grep -qxF -- "$message" "$dir.drift"; then
      cat "$dir.drift" >&2
      fail "the drift check printed no line '$message'"
    fi
  done
}

case_changelog_fragments() {
  start_case
  edit changelog.d/README.md
  expect_list "${ALWAYS[@]}" changelog self-test:test-changelog.py
}

# The consolidation row carries the resolved base shell-quoted, so a revision
# with braces reaches the checker as one argument after eval.
case_consolidation_base_quoting() {
  local rc=0 row
  start_case
  edit .github/scripts/changelog.py
  "$REAL_BASH" "$SCRIPT_REL" --list --base 'HEAD@{0}' >"$CASE_DIR.out" 2>&1 || rc=$?
  row=$(printf '%s\t%s' consolidation 'python3 .github/scripts/check-consolidation.py base HEAD@\{0\}')
  if [ "$rc" -ne 0 ] || ! grep -qxF -- "$row" "$CASE_DIR.out"; then
    cat "$CASE_DIR.out" >&2
    fail "the consolidation row does not quote the base HEAD@{0}"
  fi
}

case_changelog_selection() {
  start_case
  edit .github/scripts/changelog.py
  expect_list "${ALWAYS[@]}" changelog self-test:test-changelog.py \
    feature-discipline self-test:test-check-feature-discipline.py consolidation self-test:test-check-consolidation.py serial-order self-test:test-check-serial-order.py self-test:test-check-serial-order.py-mutations workflow-invariants self-test:test-check-workflow-invariants.py
  git checkout -q -- .github/scripts/changelog.py
  edit .github/scripts/test-changelog.py
  expect_list "${ALWAYS[@]}" changelog self-test:test-changelog.py \
    feature-discipline self-test:test-check-feature-discipline.py consolidation self-test:test-check-consolidation.py serial-order self-test:test-check-serial-order.py self-test:test-check-serial-order.py-mutations workflow-invariants self-test:test-check-workflow-invariants.py
  git checkout -q -- .github/scripts/test-changelog.py
  edit .github/workflows/changelog.yml
  expect_list "${ALWAYS[@]}" actionlint \
    feature-discipline self-test:test-check-feature-discipline.py consolidation self-test:test-check-consolidation.py serial-order self-test:test-check-serial-order.py self-test:test-check-serial-order.py-mutations workflow-invariants self-test:test-check-workflow-invariants.py
}

case_changelog_registry() {
  start_case
  python3 - <<'PY' || fail "changelog registry differs from workflow commands"
from pathlib import Path
source = Path('.github/scripts/preflight.sh').read_text()
workflow = Path('.github/workflows/changelog.yml').read_text()
for gate, command, step in (
    ('changelog', 'python3 .github/scripts/changelog.py check', 'Check changelog fragments'),
    ('self-test:test-changelog.py', 'python3 .github/scripts/test-changelog.py', 'Test changelog fragments'),
):
    row = '\t'.join((gate, command, '-', 'changelog.yml', 'changelog', step))
    assert source.splitlines().count(row) == 1, 'changelog registry mapping differs'
    assert f'      - name: {step}\n        run: {command}\n' in workflow, 'changelog workflow command differs'
PY
}

# CHANGELOG.md is Markdown outside the surface scope.
case_docs_only() {
  start_case
  edit CHANGELOG.md
  expect_list "${ALWAYS[@]}"
}

# Upstream has a workflow commit beyond origin, and the branch changes
# only Markdown from upstream/next.
case_upstream_base() {
  start_case
  git remote add origin "$CASE_DIR"
  git update-ref refs/remotes/origin/next main
  git remote add upstream "$CASE_DIR"
  edit .github/workflows/release.yml
  git add .github/workflows/release.yml
  git commit -q -m "edit the upstream workflow"
  git update-ref refs/remotes/upstream/next HEAD
  git checkout -q -b docs upstream/next
  edit CHANGELOG.md
  git add CHANGELOG.md
  git commit -q -m "edit the changelog"
  expect_list --default-base upstream/next "${ALWAYS[@]}"
}

# Origin has a workflow commit beyond local next, and the fixture has no
# upstream remote.
case_origin_base() {
  start_case
  git branch next main
  git remote add origin "$CASE_DIR"
  edit .github/workflows/release.yml
  git add .github/workflows/release.yml
  git commit -q -m "edit the origin workflow"
  git update-ref refs/remotes/origin/next HEAD
  git checkout -q -b docs origin/next
  edit CHANGELOG.md
  git add CHANGELOG.md
  git commit -q -m "edit the changelog"
  expect_list --default-base origin/next "${ALWAYS[@]}"
}

# Origin is a synced fork that contains a stale upstream/next plus a workflow
# commit, and the branch changes only Markdown from origin/next.
case_synced_fork_base() {
  start_case
  git remote add origin "$CASE_DIR"
  git remote add upstream "$CASE_DIR"
  git update-ref refs/remotes/upstream/next main
  edit .github/workflows/release.yml
  git add .github/workflows/release.yml
  git commit -q -m "edit the synced workflow"
  git update-ref refs/remotes/origin/next HEAD
  git checkout -q -b docs origin/next
  edit CHANGELOG.md
  git add CHANGELOG.md
  git commit -q -m "edit the changelog"
  expect_list --default-base origin/next "${ALWAYS[@]}"
}

# Upstream next is the default when both remotes also have main refs.
case_next_before_main_base() {
  start_case
  git remote add origin "$CASE_DIR"
  git remote add upstream "$CASE_DIR"
  git update-ref refs/remotes/origin/main main
  git update-ref refs/remotes/upstream/main main
  edit .github/workflows/release.yml
  git add .github/workflows/release.yml
  git commit -q -m "edit the integration workflow"
  git update-ref refs/remotes/upstream/next HEAD
  git checkout -q -b docs upstream/next
  edit CHANGELOG.md
  git add CHANGELOG.md
  git commit -q -m "edit the changelog"
  expect_list --default-base upstream/next "${ALWAYS[@]}"
}

# Local next is the default when neither remote has a next ref.
case_local_next_base() {
  start_case
  edit .github/workflows/release.yml
  git add .github/workflows/release.yml
  git commit -q -m "edit the local integration workflow"
  git branch next HEAD
  git checkout -q -b docs next
  edit CHANGELOG.md
  git add CHANGELOG.md
  git commit -q -m "edit the changelog"
  expect_list --default-base next "${ALWAYS[@]}"
}

# The install-surface check reads CONTRIBUTING.md, which selects its self-test.
case_install_surface_doc() {
  start_case
  edit CONTRIBUTING.md
  expect_list "${ALWAYS[@]}" self-test:test-check-install-surface.py
}

# A deleted path of the surface scope selects the self-test too.
case_deleted_install_surface_doc() {
  start_case
  git rm -q docs/guide.md
  git commit -q -m "remove the guide"
  assert_changed docs/guide.md
  expect_list "${ALWAYS[@]}" self-test:test-check-install-surface.py
}

case_welcome_workflow() {
  start_case
  edit .github/workflows/welcome.yml
  expect_list "${ALWAYS[@]}" actionlint workflow-invariants self-test:test-check-workflow-invariants.py \
    self-test:test-welcome-workflow.py self-test:test-welcome-workflow.py-mutations
}

case_welcome_mutations() {
  local status
  for status in 0 1; do
    CASE_NAME="welcome-mutations-$status"
    start_run_case
    edit .github/scripts/test-welcome-workflow.py
    write_shim "$BIN/jq" jq plain
    printf '%s\n' '.github/scripts/test-welcome-workflow.py=0' \
      ".github/scripts/test-welcome-workflow.py --mutations=$status" >>"$STATE/status"
    run_preflight
    expect_line "- \`python3 .github/scripts/test-welcome-workflow.py\`: exit 0"
    expect_line "- \`python3 .github/scripts/test-welcome-workflow.py --mutations\`: exit $status"
    grep -q ", $status failed," "$CASE_DIR.out" || fail "welcome failure count differs"
    assert_clean_calls
  done
}

case_changelog_invariants() { case_changelog_selection; }

# Only changelog.yml names this script, so its workflow must select invariants.
case_changelog_only_script() {
  copy_fixture "$FIXTURE"
  printf '# Changelog-only fixture script.\n' >.github/scripts/changelog-only-fixture.py
  cat >>.github/workflows/changelog.yml <<'EOF'
      - name: Run changelog-only fixture
        run: python3 .github/scripts/changelog-only-fixture.py
EOF
  git add .github/workflows/changelog.yml .github/scripts/changelog-only-fixture.py
  git commit -q -m "add changelog-only script fixture"
  git checkout -q -b case
  edit .github/scripts/changelog-only-fixture.py
  expect_list "${ALWAYS[@]}" feature-discipline self-test:test-check-feature-discipline.py \
    consolidation self-test:test-check-consolidation.py serial-order \
    self-test:test-check-serial-order.py self-test:test-check-serial-order.py-mutations \
    workflow-invariants self-test:test-check-workflow-invariants.py
}

case_changelog_test_invariants() {
  start_case
  edit .github/scripts/test-changelog.py
  expect_list "${ALWAYS[@]}" changelog self-test:test-changelog.py \
    feature-discipline self-test:test-check-feature-discipline.py consolidation \
    self-test:test-check-consolidation.py serial-order self-test:test-check-serial-order.py self-test:test-check-serial-order.py-mutations workflow-invariants self-test:test-check-workflow-invariants.py
}

case_helper_self_tests() {
  local script extra
  for script in test-install-packages.py test-check-production-surface.py test-check-test-results.py; do
    extra=()
    if [ "$script" = test-check-test-results.py ]; then
      extra=(self-test:test-check-test-results.py-mutations)
    fi
    CASE_NAME="helper-self-tests-$script"
    start_case
    edit ".github/scripts/$script"
    expect_list "${ALWAYS[@]}" feature-discipline self-test:test-check-feature-discipline.py \
      consolidation self-test:test-check-consolidation.py serial-order self-test:test-check-serial-order.py self-test:test-check-serial-order.py-mutations workflow-invariants \
      self-test:test-check-workflow-invariants.py "self-test:$script" ${extra[@]+"${extra[@]}"}
  done
}

case_production_helper() {
  start_case
  edit .github/scripts/check-production-surface.py
  expect_list "${ALWAYS[@]}" feature-discipline self-test:test-check-feature-discipline.py \
    consolidation self-test:test-check-consolidation.py serial-order self-test:test-check-serial-order.py self-test:test-check-serial-order.py-mutations workflow-invariants \
    self-test:test-check-workflow-invariants.py self-test:test-check-production-surface.py production-surface
}

case_install_helper() {
  start_case
  edit .github/scripts/install-packages.sh
  expect_list "${ALWAYS[@]}" feature-discipline self-test:test-check-feature-discipline.py \
    consolidation self-test:test-check-consolidation.py serial-order self-test:test-check-serial-order.py self-test:test-check-serial-order.py-mutations workflow-invariants \
    self-test:test-check-workflow-invariants.py self-test:test-install-packages.py \
    "shellcheck-changed=shellcheck -s bash .github/scripts/install-packages.sh"
}

case_results_helper() {
  start_case
  edit .github/scripts/check-test-results.py
  expect_list "${ALWAYS[@]}" feature-discipline self-test:test-check-feature-discipline.py \
    consolidation self-test:test-check-consolidation.py serial-order self-test:test-check-serial-order.py self-test:test-check-serial-order.py-mutations workflow-invariants \
    self-test:test-check-workflow-invariants.py self-test:test-check-test-results.py \
    self-test:test-check-test-results.py-mutations
}

case_triage_workflow() {
  start_case
  edit .github/workflows/triage.yml
  expect_list "${ALWAYS[@]}" actionlint workflow-invariants self-test:test-check-workflow-invariants.py \
    self-test:test-triage-workflow.py
}

case_triage_review_workflow() {
  start_case
  edit .github/workflows/triage-review.yml
  expect_list "${ALWAYS[@]}" actionlint workflow-invariants self-test:test-check-workflow-invariants.py \
    self-test:test-triage-workflow.py
}

case_triage_sweep_workflow() {
  start_case
  edit .github/workflows/triage-sweep.yml
  expect_list "${ALWAYS[@]}" actionlint workflow-invariants self-test:test-check-workflow-invariants.py \
    self-test:test-triage-workflow.py
}

# The invariants check reads release.yml, and its self-test builds fixtures
# from it, so the change selects both gates.
case_release_workflow() {
  start_case
  edit .github/workflows/release.yml
  expect_list "${ALWAYS[@]}" actionlint workflow-invariants self-test:test-check-workflow-invariants.py
}

# The invariants check reads release-rehearsal.yml, so the change selects the
# check and its self-test.
case_release_rehearsal_workflow() {
  start_case
  edit .github/workflows/release-rehearsal.yml
  expect_list "${ALWAYS[@]}" actionlint workflow-invariants self-test:test-check-workflow-invariants.py
}

case_vendored_wasm_workflow() {
  start_case
  edit .github/workflows/vendored-wasm.yml
  expect_list "${ALWAYS[@]}" actionlint workflow-invariants self-test:test-check-workflow-invariants.py
}

case_ci_yml_only() {
  start_case
  edit .github/workflows/ci.yml
  expect_list "${ALWAYS[@]}" actionlint workflow-invariants self-test:test-check-workflow-invariants.py
}

case_unlisted_workflow() {
  start_case
  edit .github/workflows/sbom.yml
  expect_list "${ALWAYS[@]}" actionlint workflow-invariants self-test:test-check-workflow-invariants.py \
    feature-discipline self-test:test-check-feature-discipline.py consolidation self-test:test-check-consolidation.py serial-order self-test:test-check-serial-order.py self-test:test-check-serial-order.py-mutations
}

case_yaml_workflow() {
  start_case
  edit .github/workflows/extra.yaml
  expect_list "${ALWAYS[@]}" actionlint workflow-invariants self-test:test-check-workflow-invariants.py \
    feature-discipline self-test:test-check-feature-discipline.py consolidation self-test:test-check-consolidation.py serial-order self-test:test-check-serial-order.py self-test:test-check-serial-order.py-mutations
}

case_python_check_script() {
  start_case
  edit .github/scripts/check-docs-style.py
  expect_list "${ALWAYS[@]}" workflow-invariants self-test:test-check-workflow-invariants.py \
    self-test:test-check-docs-style.py self-test:test-check-docs-style.py-mutations
}

# release.yml names the run evidence check, which selects its own self-test.
case_run_evidence_script() {
  start_case
  edit .github/scripts/check-run-evidence.py
  expect_list "${ALWAYS[@]}" workflow-invariants self-test:test-check-workflow-invariants.py \
    self-test:test-check-run-evidence.py
}

# A change to the proof matrix alone selects both matrix checks.
case_proof_matrix_only() {
  start_case
  edit .github/scripts/proof-matrix.toml
  expect_list "${ALWAYS[@]}" proof-matrix proof-matrix:feature-on
}

case_shell_check_script() {
  start_case
  edit .github/scripts/check-gate-tool-versions.sh
  expect_list "${ALWAYS[@]}" workflow-invariants self-test:test-check-workflow-invariants.py \
    self-test:test-check-gate-tool-versions.sh \
    "shellcheck-changed=shellcheck -s bash .github/scripts/check-gate-tool-versions.sh"
}

# The testnet acceptance driver and the three runners that its self-test reads
# or runs select that self-test, and shellcheck reads them.
# The path pattern of preflight.sh for .github/scripts/ selects the feature
# discipline, consolidation, and serial order gates.
case_testnet_driver_script() {
  local script
  start_case
  for script in run-testnet-acceptance.sh run-testnet-attempt.sh run-oracle-outcome.sh run-provider-preflight.sh; do
    edit ".github/scripts/$script"
    expect_list "${ALWAYS[@]}" workflow-invariants self-test:test-check-workflow-invariants.py \
      feature-discipline self-test:test-check-feature-discipline.py consolidation self-test:test-check-consolidation.py serial-order self-test:test-check-serial-order.py self-test:test-check-serial-order.py-mutations \
      self-test:test-run-testnet-acceptance.sh \
      "shellcheck-changed=shellcheck -s bash .github/scripts/$script"
    git checkout -q -- ".github/scripts/$script"
  done
}

# The payment evidence checker selects the testnet acceptance driver's self-test.
case_payment_evidence_script() {
  start_case
  edit .github/scripts/check-payment-evidence.py
  expect_list "${ALWAYS[@]}" workflow-invariants self-test:test-check-workflow-invariants.py \
    feature-discipline self-test:test-check-feature-discipline.py consolidation self-test:test-check-consolidation.py serial-order self-test:test-check-serial-order.py self-test:test-check-serial-order.py-mutations \
    self-test:test-run-testnet-acceptance.sh
}

# A change below scripts/deploy/, a wrapper or a sourced helper, selects
# the deployment shellcheck and the deployment harness once, in that order.
case_deploy_scripts() {
  start_case
  edit scripts/deploy/cli-launch scripts/deploy/acl-check.sh scripts/deploy/validation-common.sh
  expect_list "${ALWAYS[@]}" deploy-shellcheck deploy-harness
}

# The deployment gates run shellcheck, then the harness; a failing harness
# fails the run.
case_deploy_scripts_run() {
  start_run_case
  edit scripts/deploy/provision
  write_shim "$BIN/shellcheck" shellcheck plain
  write_shim "$BIN/perl" perl plain
  echo "scripts/deploy/test-deploy.sh=1" >>"$STATE/status"
  run_preflight
  expect_line "- \`$(registry_row deploy-harness | cut -f 2)\`: exit 1"
  expect_end 1 "preflight: 5 gates run, 1 failed, 0 unavailable"
  expect_calls "python3 .github/scripts/check-docs-style.py" "python3 .github/scripts/check-install-surface.py" \
    "bash .github/scripts/check-gate-tool-versions.sh" \
    "$(registry_row deploy-shellcheck | cut -f 2)" \
    "bash scripts/deploy/test-deploy.sh"
  assert_clean_calls
}

case_skill() {
  start_case
  edit skills/stellar-agent-wallet/SKILL.md
  expect_list "${ALWAYS[@]}" self-test:test-check-install-surface.py skill-source
}

# Directory scopes include deleted and renamed paths.
case_skill_plugin() {
  start_case
  mkdir -p .claude-plugin
  edit .claude-plugin/policy.txt
  expect_list "${ALWAYS[@]}" skill-source
}

case_skill_deleted() {
  start_case
  git rm -q skills/stellar-agent-wallet/SKILL.md
  expect_list "${ALWAYS[@]}" self-test:test-check-install-surface.py skill-source
}

case_skill_plugin_deleted() {
  start_case
  mkdir -p .claude-plugin
  edit .claude-plugin/policy.txt
  git add .claude-plugin/policy.txt
  git commit -q -m plugin
  git branch -f main HEAD
  git rm -q .claude-plugin/policy.txt
  expect_list "${ALWAYS[@]}" skill-source
}

case_skill_plugin_rename() {
  start_case
  mkdir -p .claude-plugin
  edit .claude-plugin/policy.txt
  git add .claude-plugin/policy.txt
  git commit -q -m plugin
  git branch -f main HEAD
  git mv .claude-plugin/policy.txt policy.txt
  expect_list "${ALWAYS[@]}" skill-source
}

# Execute the source gate on isolated source with no archive tools on PATH.
# The full registry's archive command must still reject a stale archive.
check_skill_source() {
  start_case
  "$REAL_PYTHON" - "$1" "$REAL_BASH" "$REAL_PYTHON" <<'PY'
import os
from pathlib import Path
import shlex
import shutil
import subprocess
import sys
import tempfile

case, bash, python = sys.argv[1:]
with tempfile.TemporaryDirectory() as temporary:
    root = Path(temporary)
    scripts = root / '.github/scripts'
    scripts.mkdir(parents=True)
    script = scripts / 'package-skill.sh'
    shutil.copyfile('.github/scripts/package-skill.sh', script)
    source = root / 'skills/stellar-agent-wallet'
    source.mkdir(parents=True)
    document = source / 'SKILL.md'
    document.write_text('# Skill\n')
    setup = root / 'skills/stellar-agent-wallet-setup'
    setup.mkdir()
    (setup / 'SKILL.md').write_text('# Setup skill\n')
    archive = root / 'skills/stellar-agent-wallet.zip'
    setup_archive = setup.with_suffix('.zip')
    stale = b'stale archive\n'
    archive.write_bytes(stale)
    tools = root / 'bin'
    tools.mkdir()
    for name in ('dirname', 'find', 'grep'):
        (tools / name).symlink_to(shutil.which(name))
    (tools / 'python3').symlink_to(python)
    scratch = root / 'scratch'
    scratch.mkdir()
    env = {**os.environ, 'PATH': str(tools), 'TMPDIR': str(scratch)}

    def run(arguments, environment=env, *, umask=-1):
        return subprocess.run([bash, str(script), *arguments], env=environment, umask=umask,
                              capture_output=True, text=True, check=False)

    if case in ('missing', 'file'):
        source.rename(root / 'saved-source')
        if case == 'file':
            source.write_text('not a directory\n')
        # No Python or find on PATH: the directory check must precede both.
        (tools / 'python3').unlink()
        (tools / 'find').unlink()
        result = run(['--check-source'])
        assert result.returncode == 1, result
        assert result.stdout == '', result
        assert result.stderr == f'skill source is not a directory: {source}\n', result
        assert not list(scratch.iterdir()), 'invalid source created staging'
    elif case == 'cr':
        document.write_bytes(b'# Skill\r\n')
    elif case == 'link':
        document.write_text('[missing](missing.md)\n')
    elif case == 'symlink':
        (source / 'alias').symlink_to(document)
    elif case == 'junk':
        (source / '.DS_Store').write_bytes(b'junk')
    elif case == 'thumbs':
        (source / 'Thumbs.db').write_bytes(b'junk')
    elif case == 'macosx':
        (source / '__MACOSX').mkdir()
    elif case == 'many-junk':
        # Exceed a pipe buffer to expose early-reader termination behavior.
        for index in range(4096):
            (source / f'alias-{index}').symlink_to(document)
    errors = {'cr': 'contains a CR byte', 'link': 'broken relative skill links',
              'symlink': 'symlink or platform-junk', 'junk': 'symlink or platform-junk',
              'thumbs': 'symlink or platform-junk', 'macosx': 'symlink or platform-junk',
              'many-junk': 'symlink or platform-junk'}
    if case in errors:
        for arguments in (['--check-source'], ['--check'], []):
            result = run(arguments)
            assert result.returncode == 1 and errors[case] in result.stderr, (case, arguments, result)
    elif case in ('missing', 'file'):
        pass  # The missing-directory diagnostic was checked above.
    elif case == 'dispatch':
        for arguments in (['--unknown'], ['--check-source', '--check']):
            result = run(arguments)
            assert result.returncode == 2 and 'usage:' in result.stderr, result
    elif case == 'archive-list-failed':
        zipinfo = tools / 'zipinfo'
        zipinfo.write_text('#!' + bash + '\nexit 23\n')
        zipinfo.chmod(0o755)
        result = run([], {**env, 'PATH': str(tools) + os.pathsep + os.environ['PATH']})
        assert result.returncode != 0, 'failed archive listing accepted'
        assert 'match source' not in result.stdout and 'built skills/' not in result.stdout, result
        assert archive.read_bytes() == stale, 'failed listing changed archive'
    elif case == 'archive-junk':
        zipinfo = tools / 'zipinfo'
        zipinfo.write_text('#!' + bash + '\nprintf "%s\\n" stellar-agent-wallet/.DS_Store\n')
        zipinfo.chmod(0o755)
        result = run(['--check'], {**os.environ, 'PATH': str(tools) + os.pathsep + os.environ['PATH']})
        assert result.returncode == 1 and result.stderr == 'skill archive contains platform junk\n', result
    else:
        registry = subprocess.run([bash, '-c', '. .github/scripts/preflight.sh; registry_records'],
                                  capture_output=True, text=True, check=True).stdout
        source_row = next(line.split('\t') for line in registry.splitlines() if line.startswith('skill-source\t'))
        assert source_row[2:] == ['-', '-', '-', '-'], 'source gate requires archive tools or cites CI'
        archive_row = next(line.split('\t') for line in registry.splitlines() if line.startswith('package-skill\t'))
        assert archive_row[2:] == ['zip,unzip,zipinfo,shasum', 'ci.yml', 'release-contracts', 'Check the skill archive'], \
            'archive gate tool requirements or CI mapping differ'
        result = run(['--check-source'])
        assert result.returncode == 0 and result.stdout == 'skill source checks pass\n', result
        assert archive.read_bytes() == stale, 'source validation changed the archive'
        assert not list(scratch.iterdir()), 'source mode created staging'
        # Run the commands selected by the actual scoped and full registries.
        scopes = ('skills/stellar-agent-wallet', '.claude-plugin')
        tracked = subprocess.check_output(['git', 'ls-files', '-z', '--', *scopes]).decode().split('\0')
        originals = {name: subprocess.check_output(['git', 'show', ':' + name]) for name in tracked if name}
        for scope in ('skills/stellar-agent-wallet/SKILL.md', '.claude-plugin/policy.txt'):
            status = subprocess.check_output(['git', 'status', '--porcelain', '--', *scopes])
            assert status == b'', f'source scopes differ from index before {scope}: {status!r}'
            path = Path(scope)
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text('# changed\n')
            plan = subprocess.run([bash, '.github/scripts/preflight.sh', '--base', 'main', '--list'],
                                  capture_output=True, text=True, check=True).stdout
            rows = dict(line.split('\t', 1) for line in plan.splitlines())
            assert 'skill-source' in rows and 'package-skill' not in rows, rows
            command = shlex.split(rows['skill-source'])
            scoped = subprocess.run([bash, *command[1:]], cwd=root, env=env,
                                    capture_output=True, text=True, check=False)
            assert scoped.returncode == 0, scoped
            assert archive.read_bytes() == stale, 'scoped source validation changed the archive'
            if scope in originals:
                path.write_bytes(originals[scope])
            else:
                path.unlink()
        status = subprocess.check_output(['git', 'status', '--porcelain', '--', *scopes])
        assert status == b'', f'source scopes differ from index after iterations: {status!r}'
        plan = subprocess.run([bash, '.github/scripts/preflight.sh', '--full', '--base', 'main', '--list'],
                              capture_output=True, text=True, check=True).stdout
        rows = dict(line.split('\t', 1) for line in plan.splitlines())
        assert 'skill-source' in rows and 'package-skill' in rows, rows
        command = shlex.split(rows['package-skill'])
        checked = subprocess.run([bash, *command], cwd=root,
                                 capture_output=True, text=True, check=False)
        assert checked.returncode == 1 and 'skill archive is stale' in checked.stderr, checked
        assert archive.read_bytes() == stale, 'archive comparison changed the archive'
        built = run([], os.environ)
        assert built.returncode == 0, built
        assert archive.is_file() and setup_archive.is_file(), 'the build left out an archive'
        assert run(['--check'], os.environ).returncode == 0, 'fresh archives rejected'
        document.chmod(0o644)
        built = run([], os.environ, umask=0o022)
        assert built.returncode == 0, built
        document.chmod(0o664)
        checked = run(['--check'], os.environ, umask=0o002)
        assert checked.returncode == 0, checked
        setup_archive.write_bytes(stale)
        checked = run(['--check'], os.environ)
        assert checked.returncode == 1, checked
        stale_path = setup_archive.relative_to(root).as_posix()
        assert f'skill archive is stale: {stale_path};' in checked.stderr, checked
        archive.write_bytes(stale)
    assert archive.read_bytes() == stale, 'source validation changed the archive'
PY
}

case_skill_source_stale() { check_skill_source stale; }
case_skill_source_cr() { check_skill_source cr; }
case_skill_source_link() { check_skill_source link; }
case_skill_source_symlink() { check_skill_source symlink; }
case_skill_source_junk() { check_skill_source junk; }
case_skill_source_dispatch() { check_skill_source dispatch; }
case_skill_source_missing() { check_skill_source missing; }
case_skill_source_file() { check_skill_source file; }
case_skill_source_thumbs() { check_skill_source thumbs; }
case_skill_source_macosx() { check_skill_source macosx; }
case_skill_source_many_junk() { check_skill_source many-junk; }
case_skill_archive_junk() { check_skill_source archive-junk; }
case_skill_archive_list_failed() { check_skill_source archive-list-failed; }
case_shell_exit_sentinels() {
  "$REAL_PYTHON" "$ROOT/.github/scripts/test-shell-exit-sentinels.py" --bash "$REAL_BASH" --target preflight.sh
  "$REAL_PYTHON" "$ROOT/.github/scripts/test-shell-exit-sentinels.py" --bash "$REAL_BASH" --target package-skill.sh
}

check_input_gate() {
  local path=$1 id=$2 count=${3:-1} times="exactly once" original_case=$CASE_NAME
  [ "$count" = 1 ] || times="$count times"
  CASE_NAME="$CASE_NAME-${path//\//-}-$id"
  start_case
  edit "$path"
  "$REAL_BASH" "$SCRIPT_REL" --list --base main >"$CASE_DIR.selected"
  [ "$(awk -F '\t' -v id="$id" '$1 == id {n++} END {print n+0}' "$CASE_DIR.selected")" = "$count" ] ||
    fail "maintenance input $path must select $id $times"
  CASE_NAME=$original_case
}

case_license_inputs() {
  local path
  for path in crates/stellar-agent-smart-account/vendor/example.wasm crates/stellar-agent-webauthn-bridge/src/web/vendor/example.js \
    .github/scripts/release/licenses.py .github/scripts/release/about.toml .github/scripts/release/about.hbs \
    .github/actions/third-party-licenses/action.yml deny.toml .github/scripts/test-licenses.py; do
    check_input_gate "$path" self-test:test-licenses.py
  done
  for path in .github/actions/macos-sign-notarize/archive.sh .github/actions/macos-sign-notarize/common.sh; do
    check_input_gate "$path" self-test:test-release-checks.sh
  done
}

case_release_notes_inputs() {
  local path
  for path in .github/scripts/release/notes.sh .github/scripts/test-release-notes.sh; do
    check_input_gate "$path" self-test:test-release-notes.sh
  done
}

case_sentinel_inputs() {
  local path
  for path in package-skill.sh test-check-binary-marker.sh check-packaged-markers.sh \
    rebuild-vendored-wasm.sh check-no-direct-sasignersetbaselined-emit.sh preflight.sh \
    release/verify-archive.sh release/verify-install.sh test-rebuild-vendored-wasm.sh test-shell-exit-sentinels.py; do
    check_input_gate ".github/scripts/$path" self-test:test-shell-exit-sentinels.py
  done
}

case_serial_inputs() {
  local path id
  for path in .github/scripts/check-serial-order.py .github/scripts/test-check-serial-order.py; do
    for id in serial-order self-test:test-check-serial-order.py self-test:test-check-serial-order.py-mutations; do
      check_input_gate "$path" "$id"
    done
  done
  path=crates/stellar-agent-network/src/clock.rs
  check_input_gate "$path" serial-order
  for id in self-test:test-check-serial-order.py self-test:test-check-serial-order.py-mutations; do
    check_input_gate "$path" "$id" 0
  done
}

case_take_inputs() {
  local path id
  for path in .github/workflows/take.yml .github/scripts/test-take-workflow.py; do
    for id in self-test:test-take-workflow.py self-test:test-take-workflow.py-mutations; do
      check_input_gate "$path" "$id"
    done
  done
}

case_take_tools() {
  local missing suffix original_case=$CASE_NAME
  for missing in yaml jq; do
    CASE_NAME="$original_case-$missing"
    start_run_case
    edit .github/workflows/take.yml
    if [ "$missing" = yaml ]; then
      echo 'import yaml=1' >>"$STATE/status"
      write_shim "$BIN/jq" jq plain
    fi
    run_preflight
    for suffix in '' ' --mutations'; do
      grep -qF -- "python3 .github/scripts/test-take-workflow.py$suffix\`: unavailable ($missing:" "$CASE_DIR.out" ||
        fail "take row$suffix must require $missing"
    done
  done
  CASE_NAME=$original_case
}

case_package_skill_script() {
  start_case
  edit .github/scripts/package-skill.sh
  expect_list "${ALWAYS[@]}" self-test:test-shell-exit-sentinels.py workflow-invariants self-test:test-check-workflow-invariants.py \
    feature-discipline self-test:test-check-feature-discipline.py consolidation self-test:test-check-consolidation.py serial-order self-test:test-check-serial-order.py self-test:test-check-serial-order.py-mutations \
    self-test:test-preflight.sh \
    "shellcheck-changed=shellcheck -s bash .github/scripts/package-skill.sh"
}

case_inbox_web() {
  start_case
  mkdir -p crates/stellar-agent-approval-ui/src/web
  edit crates/stellar-agent-approval-ui/src/web/app_shared.js
  pin_packages "stellar-agent-approval-ui stellar-agent-approval-remote stellar-agent-cli stellar-agent-mcp stellar-agent-webauthn-bridge" test-helpers,test-loopback \
    crates/stellar-agent-approval-ui/src/web/app_shared.js
  expect_list "${ALWAYS[@]}" "${PACKAGE_GATES[@]}" proof-matrix proof-matrix:feature-on inbox-js mainnet-presence-js
}

case_enroll_web() {
  start_case
  mkdir -p crates/stellar-agent-approval-ui/src/operator_enroll/web
  edit crates/stellar-agent-approval-ui/src/operator_enroll/web/operator-enroll.js
  pin_packages "stellar-agent-approval-ui stellar-agent-approval-remote stellar-agent-cli stellar-agent-mcp stellar-agent-webauthn-bridge" test-helpers,test-loopback \
    crates/stellar-agent-approval-ui/src/operator_enroll/web/operator-enroll.js
  expect_list "${ALWAYS[@]}" "${PACKAGE_GATES[@]}" proof-matrix proof-matrix:feature-on inbox-js mainnet-presence-js
}

case_bridge_web() {
  start_case
  mkdir -p crates/stellar-agent-webauthn-bridge/src/web
  edit crates/stellar-agent-webauthn-bridge/src/web/glue.js
  pin_packages "stellar-agent-webauthn-bridge stellar-agent-approval-remote stellar-agent-cli stellar-agent-smart-account-acceptance" test-helpers,test-loopback \
    crates/stellar-agent-webauthn-bridge/src/web/glue.js
  expect_list "${ALWAYS[@]}" "${PACKAGE_GATES[@]}" proof-matrix proof-matrix:feature-on inbox-js
}

# Remote web paths select the inbox row once, alongside their Rust gates.
remote_web_case() {
  local path=$1 inbox=()
  start_case
  mkdir -p "$(dirname "$path")"
  edit "$path"
  if [ "$CASE_NAME" = remote-web-deleted ]; then
    git add "$path"
    git commit -q -m "web fixture"
    git branch -f main HEAD
    python3 - "$path" <<'PY'
import pathlib, sys
pathlib.Path(sys.argv[1]).unlink()
PY
    assert_changed "$path"
  elif [ "$CASE_NAME" = remote-web ]; then
    edit "$path.other.js"
  fi
  if [ "$CASE_NAME" != remote-non-web ]; then
    inbox=(inbox-js)
  fi
  pin_packages "stellar-agent-approval-remote stellar-agent-cli" test-helpers,test-loopback "$path"
  expect_list "${ALWAYS[@]}" "${PACKAGE_GATES[@]}" proof-matrix proof-matrix:feature-on ${inbox[@]+"${inbox[@]}"}
}

case_remote_web() { remote_web_case crates/stellar-agent-approval-remote/src/web/signed-login.js; }
case_remote_web_deleted() { remote_web_case crates/stellar-agent-approval-remote/src/web/signed-login.js; }
case_remote_non_web() { remote_web_case crates/stellar-agent-approval-remote/src/web-neighbor/helper.js; }

# Build-only edges isolate each table and inheritance form. Two direct
# dependents pin sorting; a repeated edge pins deduplication. The fourth
# member depends only on a dependent and must stay out of the package list.
# Renamed edges give each dependent one lookup form, so each lookup is required.
build_edge_case() {
  start_case
  python3 - "$CASE_NAME" <<'PY'
import pathlib, sys
mode = sys.argv[1]
names = ("probe-owner", "z-direct", "b-direct", "transitive-only")
members = [f"crates/{name}" for name in names]
root = '[workspace]\nmembers = ' + repr(members).replace("'", '"') + '\n'
root += '[workspace.dependencies]\nprobe-owner = { path = "crates/probe-owner" }\n'
root += 'alias = { package = "probe-owner", path = "crates/probe-owner" }\n'
pathlib.Path("Cargo.toml").write_text(root)
table = 'target.\'cfg(unix)\'.build-dependencies' if mode.startswith("target-") else "build-dependencies"
if mode.endswith("workspace"):
    edge = 'probe-owner = { workspace = true }\n'
elif mode.endswith("renamed"):
    edge = 'alias = { workspace = true }\n'
else:
    edge = 'probe-owner = { path = "../probe-owner" }\n'
for name, member in zip(names, members):
    directory = pathlib.Path(member)
    (directory / "src").mkdir(parents=True)
    (directory / "src/lib.rs").write_text("")
    manifest = f'[package]\nname = "{name}"\nversion = "0.0.0"\n'
    if name in ("z-direct", "b-direct"):
        if mode.endswith("renamed") and name == "z-direct":
            direct = 'other = { package = "probe-owner", path = "../probe-owner" }\n'
            direct += 'other2 = { package = "probe-owner", path = "../probe-owner" }\n'
            manifest += f'[{table}]\n' + direct
        else:
            manifest += f'[{table}]\n' + edge
    elif name == "transitive-only":
        manifest += '[build-dependencies]\nz-direct = { path = "../z-direct" }\n'
    (directory / "Cargo.toml").write_text(manifest)
PY
  git add -A
  git commit -q -m "build-only fixture"
  git branch -f main HEAD
  edit crates/probe-owner/src/lib.rs
  pin_packages "probe-owner b-direct z-direct" "" crates/probe-owner/src/lib.rs
  expect_list "${ALWAYS[@]}" "${PACKAGE_GATES[@]}" proof-matrix proof-matrix:feature-on
}

case_build_path() { build_edge_case; }
case_build_workspace() { build_edge_case; }
case_build_renamed() { build_edge_case; }
case_target_build_path() { build_edge_case; }
case_target_build_workspace() { build_edge_case; }
case_target_build_renamed() { build_edge_case; }

# The fixture has no next ref. Quick mode needs neither that ref nor a diff.
# The arguments are further options of the run.
expect_quick_list() {
  local rc=0
  expected_rows "${QUICK[@]}" >"$CASE_DIR.expected"
  "$REAL_BASH" "$SCRIPT_REL" --quick "$@" --list >"$CASE_DIR.actual" 2>"$CASE_DIR.stderr" || rc=$?
  if [ "$rc" -ne 0 ] || [ -s "$CASE_DIR.stderr" ]; then
    cat "$CASE_DIR.stderr" >&2
    fail "quick list exited $rc"
  fi
  diff -u "$CASE_DIR.expected" "$CASE_DIR.actual" || fail "quick rows differ"
}

case_quick_clean() {
  start_case
  expect_quick_list
}

case_quick_dirty() {
  start_case
  edit crates/stellar-agent-sep7/src/lib.rs .github/scripts/preflight.sh CONTRIBUTING.md
  expect_quick_list
}

case_quick_list() {
  start_run_case
  run_preflight --quick --list
  [ "$RUN_RC" -eq 0 ] || fail "quick list exited $RUN_RC"
  expected_rows "${QUICK[@]}" >"$CASE_DIR.expected"
  diff -u "$CASE_DIR.expected" "$CASE_DIR.out" || fail "quick rows differ"
  record_gate_calls
  [ ! -s "$CASE_DIR.calls" ] || fail "quick list ran gates"
  assert_clean_calls
}

quick_conflict() {
  local rc=0
  start_run_case
  PATH="$BIN" "$REAL_BASH" "$SCRIPT_REL" "$@" >"$CASE_DIR.out" 2>&1 || rc=$?
  if [ "$rc" -ne 2 ] || ! grep -q '^usage: preflight.sh .*--quick' "$CASE_DIR.out"; then
    fail "quick conflict did not print usage and exit 2"
  fi
}

case_quick_full_conflict() { quick_conflict --quick --full; }
case_quick_base_conflict() { quick_conflict --base "" --quick; }
case_quick_base_main_conflict() { quick_conflict --quick --base main; }
case_quick_full_first_conflict() { quick_conflict --full --quick; }

# A failing fetch shim proves the checker runs independently of preparation.
# Exact calls pin all nine workspace commands and the absence of a fetch.
feature_discipline_run() {
  local status=$1 id command commands=()
  start_run_case
  write_shim "$BIN/cargo" cargo cargo
  printf '%s\n' 'cargo fetch=93' ".github/scripts/check-feature-discipline.py=$status" >>"$STATE/status"
  run_preflight --quick
  expect_line "- \`python3 .github/scripts/check-feature-discipline.py\`: exit $status"
  if [ "$status" -eq 0 ]; then
    expect_end 0 "preflight: 9 gates run, 0 failed, 0 unavailable"
  else
    expect_end 1 "preflight: 9 gates run, 1 failed, 0 unavailable"
  fi
  for id in "${QUICK[@]}"; do
    command=$(registry_row "$id" | cut -f 2)
    commands+=("${command#"$RUSTDOC_PREFIX"}")
  done
  expect_calls "${commands[@]}"
  assert_clean_calls
}

case_feature_discipline_success() { feature_discipline_run 0; }
case_feature_discipline_failure() { feature_discipline_run 7; }

# The MCP manifest inherits stellar-agent-sep7 from [workspace.dependencies].
case_one_crate() {
  start_case
  edit crates/stellar-agent-sep7/src/lib.rs
  pin_packages "stellar-agent-sep7 stellar-agent-mcp stellar-agent-cli" test-helpers,test-loopback crates/stellar-agent-sep7/src/lib.rs
  expect_list "${ALWAYS[@]}" "${PACKAGE_GATES[@]}" proof-matrix proof-matrix:feature-on
}

# SEP-43 selects its direct dependents MCP, MPP, and x402. The MCP tests run
# the CLI executable, so the CLI follows them; the CLI has no SEP-43 edge.
case_sep43_through_mcp() {
  start_case
  mkdir -p crates/stellar-agent-sep43/src
  edit crates/stellar-agent-sep43/src/lib.rs
  pin_packages "stellar-agent-sep43 stellar-agent-mcp stellar-agent-mpp stellar-agent-x402 stellar-agent-cli" test-helpers,test-loopback \
    crates/stellar-agent-sep43/src/lib.rs
  expect_list "${ALWAYS[@]}" "${PACKAGE_GATES[@]}" proof-matrix proof-matrix:feature-on
}

case_two_owners() {
  start_case
  edit crates/stellar-agent-sep7/src/lib.rs crates/stellar-agent-sep5/src/lib.rs
  pin_packages "stellar-agent-sep5 stellar-agent-sep7 stellar-agent-cli stellar-agent-mcp stellar-agent-pool" \
    test-helpers,test-hooks,test-loopback crates/stellar-agent-sep7/src/lib.rs crates/stellar-agent-sep5/src/lib.rs
  expect_list "${ALWAYS[@]}" "${PACKAGE_GATES[@]}" proof-matrix proof-matrix:feature-on
}

# Core, headless-keyring and the CLI depend on windows-identity only in their
# Windows target tables.
case_target_specific_edge() {
  start_case
  edit crates/stellar-agent-windows-identity/src/lib.rs
  pin_packages "stellar-agent-windows-identity stellar-agent-cli stellar-agent-core stellar-agent-headless-keyring" test-helpers,test-loopback \
    crates/stellar-agent-windows-identity/src/lib.rs
  expect_list "${ALWAYS[@]}" "${PACKAGE_GATES[@]}" proof-matrix proof-matrix:feature-on production-surface
}

# Most members reach test-support through a dev-dependency path; the
# smart-account crate is among them. test-support owns the change, so its
# Friendbot unit tests run.
case_dev_dependency_edge() {
  start_case
  edit crates/stellar-agent-test-support/src/lib.rs
  pin_packages "stellar-agent-test-support stellar-agent-anchor stellar-agent-approval-remote \
stellar-agent-approval-ui stellar-agent-claimable stellar-agent-cli stellar-agent-core stellar-agent-defi \
stellar-agent-defindex stellar-agent-dex stellar-agent-headless-keyring stellar-agent-mcp stellar-agent-mpp \
stellar-agent-network stellar-agent-nonce stellar-agent-pool stellar-agent-sep10 stellar-agent-sep43 stellar-agent-sep48 \
stellar-agent-sep7 stellar-agent-smart-account stellar-agent-smart-account-acceptance \
stellar-agent-stablecoin stellar-agent-toolsets stellar-agent-toolsets-install stellar-agent-toolsets-runtime stellar-agent-x402" \
    test-helpers,test-hooks,test-loopback,verifier-registry crates/stellar-agent-test-support/src/lib.rs
  expect_list "${ALWAYS[@]}" "${PACKAGE_GATES[@]}" proof-matrix proof-matrix:feature-on test-support-friendbot production-surface
}

# The acceptance member reaches sep48 only through an optional dependency,
# and an optional edge selects a dependent like any other edge.
case_optional_dependency_edge() {
  start_case
  mkdir -p crates/stellar-agent-sep48/src
  edit crates/stellar-agent-sep48/src/lib.rs
  pin_packages "stellar-agent-sep48 stellar-agent-mcp stellar-agent-smart-account-acceptance stellar-agent-cli" test-helpers,test-loopback \
    crates/stellar-agent-sep48/src/lib.rs
  expect_list "${ALWAYS[@]}" "${PACKAGE_GATES[@]}" proof-matrix proof-matrix:feature-on
}

case_root_manifest() {
  start_case
  edit Cargo.toml
  expect_list "${ALWAYS[@]}" self-test:test-check-install-surface.py "${RUST[@]}" test \
    test-support-friendbot production-surface
}

case_lockfile() {
  start_case
  edit Cargo.lock
  expect_list "${ALWAYS[@]}" "${RUST[@]}" test test-support-friendbot production-surface
}

case_toolchain() {
  start_case
  edit rust-toolchain.toml
  expect_list "${ALWAYS[@]}" "${RUST[@]}" test test-support-friendbot production-surface workflow-invariants self-test:test-check-workflow-invariants.py
}

case_unowned_rust_path() {
  start_case
  mkdir -p tests
  edit tests/unowned.rs
  expect_list "${ALWAYS[@]}" "${RUST[@]}" test test-support-friendbot production-surface
}

# The install-surface check reads the binstall metadata of the wallet crate
# manifests.
case_wallet_manifest() {
  start_case
  edit crates/stellar-agent-cli/Cargo.toml
  pin_packages stellar-agent-cli test-helpers,test-loopback crates/stellar-agent-cli/Cargo.toml
  expect_list "${ALWAYS[@]}" self-test:test-check-install-surface.py "${PACKAGE_GATES[@]}"
}

case_removed_member() {
  start_case
  git rm -q -r crates/stellar-agent-sep53
  git commit -q -m "remove sep53"
  assert_changed crates/stellar-agent-sep53/Cargo.toml
  expect_list "${ALWAYS[@]}" "${RUST[@]}" test test-support-friendbot production-surface
}

case_untracked_test_file() {
  start_case
  printf '#[test]\nfn new_case() {}\n' >crates/stellar-agent-sep7/tests/new_case.rs
  assert_changed crates/stellar-agent-sep7/tests/new_case.rs
  pin_packages "stellar-agent-sep7 stellar-agent-mcp stellar-agent-cli" test-helpers,test-loopback crates/stellar-agent-sep7/tests/new_case.rs
  expect_list "${ALWAYS[@]}" "${PACKAGE_GATES[@]}" proof-matrix proof-matrix:feature-on
}

# Markdown under the test fixtures of a crate is outside the surface scope.
case_fixture_markdown() {
  start_case
  mkdir -p crates/stellar-agent-sep7/tests/fixtures
  printf '# Fixture\n' >crates/stellar-agent-sep7/tests/fixtures/notes.md
  assert_changed crates/stellar-agent-sep7/tests/fixtures/notes.md
  pin_packages "stellar-agent-sep7 stellar-agent-mcp stellar-agent-cli" test-helpers,test-loopback \
    crates/stellar-agent-sep7/tests/fixtures/notes.md
  expect_list "${ALWAYS[@]}" "${PACKAGE_GATES[@]}" proof-matrix proof-matrix:feature-on
}

# A crate source and a crate test each select both proof-matrix checks.
case_crate_sources_select_proof_matrix() {
  start_case
  edit crates/stellar-agent-sep7/src/lib.rs
  printf '#[test]\nfn renamed_case() {}\n' >crates/stellar-agent-sep7/tests/renamed_case.rs
  assert_changed crates/stellar-agent-sep7/tests/renamed_case.rs
  pin_packages "stellar-agent-sep7 stellar-agent-mcp stellar-agent-cli" test-helpers,test-loopback crates/stellar-agent-sep7/src/lib.rs \
    crates/stellar-agent-sep7/tests/renamed_case.rs
  expect_list "${ALWAYS[@]}" "${PACKAGE_GATES[@]}" proof-matrix proof-matrix:feature-on
}

case_committed_cross_scope_rename() {
  start_case
  git mv skills/stellar-agent-wallet/SKILL.md docs/skill.md
  git commit -q -m "move the skill"
  assert_changed skills/stellar-agent-wallet/SKILL.md docs/skill.md
  expect_list "${ALWAYS[@]}" self-test:test-check-install-surface.py skill-source
}

# The staged rename has two NUL-delimited paths outside the Rust scope.
# Its source, xx/Cargo.toml, has a three-byte directory prefix.
case_staged_rename_record() {
  copy_fixture "$FIXTURE"
  mkdir xx
  printf '[package]\nname = "xx"\n' >xx/Cargo.toml
  git add xx/Cargo.toml
  git commit -q -m "add xx"
  git checkout -q -b case
  git mv xx/Cargo.toml yy.txt
  git status --porcelain=v1 >"$CASE_DIR.porcelain"
  grep -qxF 'R  xx/Cargo.toml -> yy.txt' "$CASE_DIR.porcelain" || fail "git status shows no rename record"
  assert_changed xx/Cargo.toml yy.txt
  expect_list "${ALWAYS[@]}"
}

case_spaces_and_an_apostrophe() {
  local shellcheck_call
  start_case
  : >".github/scripts/with space.sh"
  : >".github/scripts/it's.sh"
  assert_changed ".github/scripts/with space.sh" ".github/scripts/it's.sh"
  expect_list "${ALWAYS[@]}" \
    "shellcheck-changed=shellcheck -s bash '.github/scripts/it'\"'\"'s.sh' '.github/scripts/with space.sh'"

  # Execution passes the two pathnames to shellcheck as two arguments.
  CASE_NAME="$CASE_NAME-run"
  start_run_case
  : >".github/scripts/with space.sh"
  : >".github/scripts/it's.sh"
  write_shim "$BIN/shellcheck" shellcheck plain
  run_preflight
  expect_end 1 "preflight: 9 gates run, 0 failed, 2 unavailable"
  shellcheck_call=$(argv_record shellcheck -s bash ".github/scripts/it's.sh" ".github/scripts/with space.sh")
  record_gate_calls
  if [ "$(grep -c '^\["shellcheck"' "$CASE_DIR.calls")" -ne 1 ] ||
    ! grep -qxF -- "$shellcheck_call" "$CASE_DIR.calls"; then
    cat "$CASE_DIR.calls" >&2
    fail "shellcheck received other arguments"
  fi
  assert_clean_calls "$shellcheck_call"
}

# --full selects every row but the two doctest rows, which --no-suites selects.
case_full() {
  local ids=() id original=0 added=0
  start_case
  edit CONTRIBUTING.md
  while IFS=$'\t' read -r id _; do
    case "$id" in
      doctest | feature-on:doctest) continue ;;
      changelog | self-test:test-changelog.py | self-test:test-classify-self-tests.py | consolidation | \
        self-test:test-check-consolidation.py | skill-source | serial-order | self-test:test-check-serial-order.py | \
        self-test:test-check-serial-order.py-mutations | \
        self-test:test-shell-exit-sentinels.py | self-test:test-take-workflow.py-mutations | \
        self-test:test-check-test-results.py-mutations | self-test:test-licenses.py) added=$((added + 1)) ;;
      *) original=$((original + 1)) ;;
    esac
    ids+=("$id")
  done <<<"$EXPECTED_REGISTRY"
  if [ "$original" -ne 74 ] || [ "$added" -ne 13 ]; then
    fail "the expected registry requires 87 rows besides the doctest rows (74 original plus 13 added)"
  fi
  expect_list --full "${ids[@]}"
}

# --full --no-suites keeps every --full row but the test suites, the
# Friendbot unit tests, the coverage runs, and their floor checks, and adds
# both doctest rows.
case_no_suites_full() {
  local ids=() id
  start_case
  edit CONTRIBUTING.md
  while IFS=$'\t' read -r id _; do
    case "$id" in
      test | feature-on:test | test-support-friendbot | coverage | coverage-floors | coverage:feature-on | \
        coverage-floors:feature-on) ;;
      *) ids+=("$id") ;;
    esac
  done <<<"$EXPECTED_REGISTRY"
  [ "${#ids[@]}" -eq 82 ] || fail "the --full --no-suites selection requires 82 rows, not ${#ids[@]}"
  expect_list --full --no-suites "${ids[@]}"
}

# A workspace selection runs the workspace doctest commands in place of the
# test rows and drops the Friendbot unit tests, with --base and with the
# default base. deny.toml selects no row that carries the base.
case_no_suites_workspace() {
  start_case
  edit deny.toml
  expect_list --no-suites "${ALWAYS[@]}" self-test:test-licenses.py "${RUST[@]}" doctest production-surface
  git branch next main
  expect_list --default-base next --no-suites "${ALWAYS[@]}" self-test:test-licenses.py "${RUST[@]}" doctest production-surface
}

# --quick selects no test row, so --no-suites leaves its nine rows unchanged.
case_no_suites_quick() {
  start_case
  edit crates/stellar-agent-sep7/src/lib.rs
  expect_quick_list --no-suites
}

# The doctest commands list the library packages of the selection in its
# order: sep43 and MCP declare [lib] tables, MPP and x402 have an implicit
# src/lib.rs, and the binary-only CLI stays out. The libraries declare
# mainnet-write and test-helpers but not test-loopback.
case_no_suites_libraries() {
  start_case
  mkdir -p crates/stellar-agent-sep43/src
  edit crates/stellar-agent-sep43/src/lib.rs
  pin_packages "stellar-agent-sep43 stellar-agent-mcp stellar-agent-mpp stellar-agent-x402 stellar-agent-cli" test-helpers,test-loopback \
    crates/stellar-agent-sep43/src/lib.rs
  suite_free_gates
  expect_list --no-suites "${ALWAYS[@]}" "${SUITE_FREE_GATES[@]}" proof-matrix proof-matrix:feature-on \
    "doctest=cargo test -p stellar-agent-sep43 -p stellar-agent-mcp -p stellar-agent-mpp -p stellar-agent-x402 --no-default-features --features test-helpers --doc" \
    "feature-on:doctest=cargo test -p stellar-agent-sep43 -p stellar-agent-mcp -p stellar-agent-mpp -p stellar-agent-x402 --features mainnet-write,test-helpers --doc"
}

# Of the selected packages, sep5 has an implicit src/lib.rs and pool a [lib]
# table without one; neither declares test-loopback or mainnet-write, which
# the binary-only CLI declares, so the doctest commands omit both.
case_no_suites_features() {
  start_case
  [ ! -e crates/stellar-agent-pool/src/lib.rs ] || fail "the fixture holds the pool src/lib.rs"
  edit crates/stellar-agent-sep5/src/lib.rs
  pin_packages "stellar-agent-sep5 stellar-agent-cli stellar-agent-pool" test-helpers,test-hooks,test-loopback \
    crates/stellar-agent-sep5/src/lib.rs
  suite_free_gates
  expect_list --no-suites "${ALWAYS[@]}" "${SUITE_FREE_GATES[@]}" proof-matrix proof-matrix:feature-on \
    "doctest=cargo test -p stellar-agent-sep5 -p stellar-agent-pool --no-default-features --features test-helpers,test-hooks --doc" \
    "feature-on:doctest=cargo test -p stellar-agent-sep5 -p stellar-agent-pool --features test-helpers,test-hooks --doc"
}

# A library that declares no offline feature and no mainnet-write gets doctest
# commands without --features.
case_no_suites_featureless() {
  start_case
  mkdir -p crates/probe-owner/src
  : >crates/probe-owner/src/lib.rs
  printf '[package]\nname = "probe-owner"\nversion = "0.0.0"\n' >crates/probe-owner/Cargo.toml
  printf '[workspace]\nmembers = ["crates/probe-owner"]\n' >Cargo.toml
  git add -A
  git commit -q -m "featureless library"
  git branch -f main HEAD
  edit crates/probe-owner/src/lib.rs
  pin_packages probe-owner "" crates/probe-owner/src/lib.rs
  suite_free_gates
  expect_list --no-suites "${ALWAYS[@]}" "${SUITE_FREE_GATES[@]}" proof-matrix proof-matrix:feature-on \
    "doctest=cargo test -p probe-owner --no-default-features --doc" \
    "feature-on:doctest=cargo test -p probe-owner --doc"
}

# A selection of the binary-only CLI alone selects no doctest row. A
# src/lib.rs gives the CLI a library target, and autolib = false removes it.
case_no_suites_no_library() {
  start_case
  edit crates/stellar-agent-cli/Cargo.toml
  pin_packages stellar-agent-cli test-helpers,test-loopback crates/stellar-agent-cli/Cargo.toml
  suite_free_gates
  expect_list --no-suites "${ALWAYS[@]}" self-test:test-check-install-surface.py "${SUITE_FREE_GATES[@]}"
  mkdir -p crates/stellar-agent-cli/src
  : >crates/stellar-agent-cli/src/lib.rs
  assert_changed crates/stellar-agent-cli/src/lib.rs
  expect_list --no-suites "${ALWAYS[@]}" self-test:test-check-install-surface.py "${SUITE_FREE_GATES[@]}" \
    proof-matrix proof-matrix:feature-on \
    "doctest=cargo test -p stellar-agent-cli --no-default-features --features test-helpers,test-loopback --doc" \
    "feature-on:doctest=cargo test -p stellar-agent-cli --features mainnet-write,test-helpers,test-loopback --doc"
  replace_line crates/stellar-agent-cli/Cargo.toml '[package]' '[package]' 'autolib = false'
  expect_list --no-suites "${ALWAYS[@]}" self-test:test-check-install-surface.py "${SUITE_FREE_GATES[@]}" \
    proof-matrix proof-matrix:feature-on
}

# The usage line names --no-suites.
case_no_suites_usage() {
  local rc=0
  start_case
  "$REAL_BASH" "$SCRIPT_REL" --suites >"$CASE_DIR.out" 2>&1 || rc=$?
  if [ "$rc" -ne 2 ] || [ "$(cat "$CASE_DIR.out")" != \
    "usage: preflight.sh [--base <ref>] [--full | --quick] [--no-suites] [--list] (--quick excludes --base)" ]; then
    cat "$CASE_DIR.out" >&2
    fail "an unknown option exited $rc without the usage line"
  fi
}

# The vendored REFERENCE.md is Markdown outside the surface scope.
case_vendored() {
  start_case
  edit crates/stellar-agent-smart-account/vendor/cap85-beacon/v0.1.0/REFERENCE.md
  pin_packages "stellar-agent-smart-account stellar-agent-approval-remote stellar-agent-cli \
stellar-agent-defindex stellar-agent-dex stellar-agent-mcp stellar-agent-smart-account-acceptance \
stellar-agent-webauthn-bridge" test-helpers,test-hooks,test-loopback \
    crates/stellar-agent-smart-account/vendor/cap85-beacon/v0.1.0/REFERENCE.md
  expect_list "${ALWAYS[@]}" self-test:test-licenses.py vendored-tree-check "${PACKAGE_GATES[@]}" production-surface
}

case_contracts() {
  start_case
  printf '// extra\n' >contracts/cap85-beacon/src/extra.rs
  assert_changed contracts/cap85-beacon/src/extra.rs
  expect_list "${ALWAYS[@]}" vendored-tree-check
  rm contracts/cap85-beacon/src/extra.rs
  # A build script under contracts/ matches only */build.rs, not crates/*.rs.
  edit contracts/cap85-beacon/build.rs
  expect_list "${ALWAYS[@]}" feature-discipline self-test:test-check-feature-discipline.py \
    consolidation serial-order vendored-tree-check
}

case_action_script() {
  start_case
  edit .github/actions/macos-sign-notarize/sign-notarize.sh
  expect_list "${ALWAYS[@]}" actionlint workflow-invariants self-test:test-check-workflow-invariants.py \
    "shellcheck-changed=shellcheck -s bash .github/actions/macos-sign-notarize/sign-notarize.sh"
}

# release.yml names the helper, so the computed input set of the invariants
# gate holds it; the helper has no self-test.
case_invariants_helper() {
  start_case
  # shellcheck disable=SC2016 # The inner shell expands its own argument.
  "$REAL_BASH" -c '. "$1" && invariant_script_paths' paths "$SCRIPT_REL" >"$CASE_DIR.inputs"
  if ! grep -qxF .github/scripts/release-preflight-version-check.sh "$CASE_DIR.inputs"; then
    cat "$CASE_DIR.inputs" >&2
    fail "the invariants inputs lack release-preflight-version-check.sh"
  fi
  edit .github/scripts/release-preflight-version-check.sh
  expect_list "${ALWAYS[@]}" workflow-invariants self-test:test-check-workflow-invariants.py \
    "shellcheck-changed=shellcheck -s bash .github/scripts/release-preflight-version-check.sh"
}

# release.yml and release-rehearsal.yml name build.sh and sodium.sh;
# notarize-smoke.yml names copy-alias.sh, all under .github/scripts/release/.
# The computed input set of the invariants gate holds these scripts, and a
# change to one selects the check and its self-test. A change to sodium.sh,
# check-host.sh, copy-alias.sh or verify-signatures.sh also selects the
# release checks, which hold their stub-tool tests.
case_release_build_scripts() {
  local script
  start_case
  # shellcheck disable=SC2016 # The inner shell expands its own argument.
  "$REAL_BASH" -c '. "$1" && invariant_script_paths' paths "$SCRIPT_REL" >"$CASE_DIR.inputs"
  for script in build.sh sodium.sh copy-alias.sh; do
    if ! grep -qxF ".github/scripts/release/$script" "$CASE_DIR.inputs"; then
      cat "$CASE_DIR.inputs" >&2
      fail "the invariants inputs lack .github/scripts/release/$script"
    fi
  done
  edit .github/scripts/release/build.sh
  expect_list "${ALWAYS[@]}" workflow-invariants self-test:test-check-workflow-invariants.py \
    "shellcheck-changed=shellcheck -s bash .github/scripts/release/build.sh"
  git checkout -q -- .github/scripts/release/build.sh
  edit .github/scripts/release/sodium.sh
  expect_list "${ALWAYS[@]}" workflow-invariants self-test:test-check-workflow-invariants.py \
    self-test:test-release-checks.sh "shellcheck-changed=shellcheck -s bash .github/scripts/release/sodium.sh"
  git checkout -q -- .github/scripts/release/sodium.sh
  for script in check-host.sh copy-alias.sh verify-signatures.sh; do
    edit ".github/scripts/release/$script"
    expect_list "${ALWAYS[@]}" workflow-invariants self-test:test-check-workflow-invariants.py \
      self-test:test-release-checks.sh "shellcheck-changed=shellcheck -s bash .github/scripts/release/$script"
    git checkout -q -- ".github/scripts/release/$script"
  done
  edit .github/scripts/test-publish-release-evidence.py
  expect_list "${ALWAYS[@]}" workflow-invariants self-test:test-check-workflow-invariants.py \
    self-test:test-publish-release-evidence.py
}

case_publish_evidence_workflow() {
  start_case
  edit .github/workflows/publish.yml
  expect_list "${ALWAYS[@]}" actionlint workflow-invariants self-test:test-check-workflow-invariants.py \
    self-test:test-publish-release-evidence.py \
    feature-discipline self-test:test-check-feature-discipline.py consolidation self-test:test-check-consolidation.py serial-order self-test:test-check-serial-order.py self-test:test-check-serial-order.py-mutations
}

case_publish_evidence_provenance() {
  start_case
  edit .github/scripts/check-provenance.py
  expect_list "${ALWAYS[@]}" workflow-invariants self-test:test-check-workflow-invariants.py \
    self-test:test-check-provenance.py self-test:test-publish-release-evidence.py \
    feature-discipline self-test:test-check-feature-discipline.py consolidation self-test:test-check-consolidation.py serial-order self-test:test-check-serial-order.py self-test:test-check-serial-order.py-mutations
}

case_publish_evidence_sums() {
  start_case
  edit .github/scripts/fixtures/SHA256SUMS
  expect_list "${ALWAYS[@]}" self-test:test-check-provenance.py self-test:test-publish-release-evidence.py \
    feature-discipline self-test:test-check-feature-discipline.py consolidation self-test:test-check-consolidation.py serial-order self-test:test-check-serial-order.py self-test:test-check-serial-order.py-mutations
}

case_publish_evidence_fixture() {
  start_case
  edit .github/scripts/fixtures/stellar-agent-0.1.0-alpha.12.intoto.jsonl
  expect_list "${ALWAYS[@]}" self-test:test-check-provenance.py self-test:test-publish-release-evidence.py \
    feature-discipline self-test:test-check-feature-discipline.py consolidation self-test:test-check-consolidation.py serial-order self-test:test-check-serial-order.py self-test:test-check-serial-order.py-mutations
}

case_publish_evidence_jq() {
  start_case
  if [ "$(awk -F '\t' '$1 == "self-test:test-publish-release-evidence.py" { print $3 }' "$SCRIPT_REL")" != jq ]; then
    fail "the publish evidence registry row must require jq"
  fi
}

case_duplicate_triggers() {
  start_case
  edit .github/scripts/check-docs-style.py .github/scripts/test-check-docs-style.py
  expect_list "${ALWAYS[@]}" workflow-invariants self-test:test-check-workflow-invariants.py \
    self-test:test-check-docs-style.py self-test:test-check-docs-style.py-mutations
}

case_nextest_config() {
  start_case
  mkdir -p .config
  edit .config/nextest.toml
  # The profile selects the same invariant gates as rust-toolchain.toml.
  expect_list "${ALWAYS[@]}" workflow-invariants self-test:test-check-workflow-invariants.py
}

case_changed_self_test() {
  start_case
  edit .github/scripts/test-compare-crate-sums.py .github/scripts/test-check-docs-style.py \
    .github/scripts/test-rebuild-vendored-wasm.sh
  expect_list "${ALWAYS[@]}" self-test:test-shell-exit-sentinels.py workflow-invariants self-test:test-compare-crate-sums.py \
    self-test:test-check-workflow-invariants.py \
    self-test:test-check-docs-style.py self-test:test-check-docs-style.py-mutations \
    self-test:test-rebuild-vendored-wasm.sh self-test:test-rebuild-vendored-wasm.sh-mutations \
    "shellcheck-changed=shellcheck -s bash .github/scripts/test-rebuild-vendored-wasm.sh"
}

case_rebuild_wasm_script() {
  start_case
  edit .github/scripts/rebuild-vendored-wasm.sh
  expect_list "${ALWAYS[@]}" self-test:test-shell-exit-sentinels.py workflow-invariants self-test:test-check-workflow-invariants.py \
    self-test:test-rebuild-vendored-wasm.sh self-test:test-rebuild-vendored-wasm.sh-mutations vendored-tree-check \
    "shellcheck-changed=shellcheck -s bash .github/scripts/rebuild-vendored-wasm.sh"
}

# A deleted script still selects the gates of its scope, but it is never an
# operand of the shellcheck-changed gate.
case_deleted_shell_script() {
  start_case
  git rm -q .github/scripts/check-ref-on-main.sh
  git commit -q -m "remove check-ref-on-main.sh"
  assert_changed .github/scripts/check-ref-on-main.sh
  expect_list "${ALWAYS[@]}" workflow-invariants self-test:test-check-ref-on-main.sh \
    self-test:test-check-workflow-invariants.py
}

# A deleted self-test file selects neither its own records nor shellcheck.
# ci.yml names it, so the workflow checks run.
case_deleted_self_test() {
  start_case
  git rm -q .github/scripts/test-check-ref-on-main.sh .github/scripts/test-check-docs-style.py \
    .github/scripts/test-rebuild-vendored-wasm.sh .github/scripts/test-welcome-workflow.py \
    .github/scripts/test-check-binary-marker.sh .github/scripts/test-shell-exit-sentinels.py
  assert_changed .github/scripts/test-check-ref-on-main.sh .github/scripts/test-check-docs-style.py \
    .github/scripts/test-rebuild-vendored-wasm.sh .github/scripts/test-welcome-workflow.py \
    .github/scripts/test-check-binary-marker.sh .github/scripts/test-shell-exit-sentinels.py
  expect_list "${ALWAYS[@]}" workflow-invariants self-test:test-check-workflow-invariants.py
}

case_unavailable_tool() {
  local version
  start_run_case
  edit .github/workflows/ci.yml
  if (
    PATH=$BIN
    command -v actionlint >/dev/null 2>&1
  ); then
    fail "actionlint resolves on the controlled PATH"
  fi
  run_preflight
  version=$(sed -n 's/.*actionlint_\([0-9][0-9.]*\)_linux_amd64.*/\1/p' .github/workflows/install-surface.yml)
  [ -n "$version" ] || fail "install-surface.yml pins no actionlint archive"
  expect_line "- \`actionlint\`: unavailable (actionlint: brew install actionlint, or the $version release archive for your platform (actionlint_${version}_<os>_<arch>.tar.gz))"
  expect_end 1 "preflight: 13 gates run, 0 failed, 3 unavailable"
  expect_calls "python3 .github/scripts/check-docs-style.py" "python3 .github/scripts/check-install-surface.py" \
    "bash .github/scripts/check-gate-tool-versions.sh" \
    "python3 .github/scripts/check-consolidation.py base main" \
    "python3 .github/scripts/test-check-consolidation.py --mutations" \
    "python3 .github/scripts/check-serial-order.py" \
    "python3 .github/scripts/test-check-serial-order.py" \
    "python3 .github/scripts/test-check-serial-order.py --mutations" \
    "python3 .github/scripts/check-workflow-invariants.py" \
    "python3 .github/scripts/test-install-packages.py" "python3 .github/scripts/test-check-test-results.py" \
    "python3 .github/scripts/test-check-test-results.py --mutations" \
    "python3 .github/scripts/test-check-workflow-invariants.py"
  assert_clean_calls
}

# Without PyYAML, both workflow-invariants rows report unavailable with the
# virtual-environment hint, and the summary counts them with the two cargo
# rows. actionlint passes, so only those four rows are unavailable.
case_missing_pyyaml() {
  local hint
  start_run_case
  edit .github/workflows/ci.yml
  write_shim "$BIN/actionlint" actionlint plain
  echo "import yaml=1" >>"$STATE/status"
  run_preflight
  # shellcheck disable=SC2016 # The hint holds a literal $PWD and $PATH.
  hint='python3 -m venv .venv && .venv/bin/python -m pip install --require-hashes -r .github/scripts/workflow-check-requirements.txt && export PATH=$PWD/.venv/bin:$PATH'
  expect_line "- \`python3 .github/scripts/check-workflow-invariants.py\`: unavailable (yaml: $hint)"
  expect_line "- \`python3 .github/scripts/test-check-workflow-invariants.py\`: unavailable (yaml: $hint)"
  expect_end 1 "preflight: 12 gates run, 0 failed, 4 unavailable"
  expect_calls "python3 .github/scripts/check-docs-style.py" "python3 .github/scripts/check-install-surface.py" \
    "bash .github/scripts/check-gate-tool-versions.sh" "actionlint" \
    "python3 .github/scripts/check-consolidation.py base main" \
    "python3 .github/scripts/test-check-consolidation.py --mutations" \
    "python3 .github/scripts/check-serial-order.py" \
    "python3 .github/scripts/test-check-serial-order.py" \
    "python3 .github/scripts/test-check-serial-order.py --mutations" \
    "python3 .github/scripts/test-install-packages.py" "python3 .github/scripts/test-check-test-results.py" \
    "python3 .github/scripts/test-check-test-results.py --mutations"
  assert_clean_calls
}

# Runs the exit aggregation scenario: ci.yml and check-docs-style.py change,
# actionlint exits 3, and every other gate exits 0.
run_exit_aggregation() {
  start_run_case
  edit .github/workflows/ci.yml .github/scripts/check-docs-style.py
  write_shim "$BIN/actionlint" actionlint plain
  echo actionlint=3 >>"$STATE/status"
  run_preflight
}

# The exit aggregation case, its table, and the two mutation messages quote
# gate totals by hand. Keep those numbers pinned together so adding a gate
# cannot leave one of them stale.
case_gate_count_pinning() {
  local script="$ROOT/.github/scripts/test-preflight.sh"
  local aggregation table failed_mutation unavailable unavailable_mutation
  aggregation=$(sed -n 's/^  expect_end 1 "preflight: \([0-9][0-9]*\) gates run, 1 failed, 2 unavailable"$/\1/p' "$script" | head -n 1)
  table=$(sed -n 's/^      "preflight: \([0-9][0-9]*\) gates run, 1 failed, 2 unavailable"$/\1/p' "$script" | head -n 1)
  failed_mutation=$(mutation_case failed-gate | sed -n "s/.*preflight: \([0-9][0-9]*\) gates run, 1 failed, 2 unavailable'.*/\1/p")
  unavailable=$(sed -n 's/^  expect_end 1 "preflight: \([0-9][0-9]*\) gates run, 0 failed, 3 unavailable"$/\1/p' "$script" | head -n 1)
  unavailable_mutation=$(mutation_case unavailable-gate | sed -n "s/.*preflight: \([0-9][0-9]*\) gates run, 0 failed, 3 unavailable'.*/\1/p")
  [ -n "$aggregation" ] || fail "no exit aggregation gate count found"
  [ "$aggregation" = "$table" ] || fail "table quotes $table gates, expected $aggregation"
  [ "$aggregation" = "$failed_mutation" ] || fail "failed-gate quotes $failed_mutation gates, expected $aggregation"
  [ -n "$unavailable" ] || fail "no unavailable-tool gate count found"
  [ "$unavailable" = "$unavailable_mutation" ] || fail "unavailable-gate quotes $unavailable_mutation gates, expected $unavailable"
}

case_exit_aggregation() {
  run_exit_aggregation
  expect_line "- \`actionlint\`: exit 3"
  expect_end 1 "preflight: 16 gates run, 1 failed, 2 unavailable"
  expect_calls "python3 .github/scripts/check-docs-style.py" "python3 .github/scripts/check-install-surface.py" \
    "bash .github/scripts/check-gate-tool-versions.sh" "actionlint" \
    "python3 .github/scripts/check-consolidation.py base main" \
    "python3 .github/scripts/test-check-consolidation.py --mutations" \
    "python3 .github/scripts/check-serial-order.py" \
    "python3 .github/scripts/test-check-serial-order.py" \
    "python3 .github/scripts/test-check-serial-order.py --mutations" \
    "python3 .github/scripts/check-workflow-invariants.py" \
    "python3 .github/scripts/test-install-packages.py" "python3 .github/scripts/test-check-test-results.py" \
    "python3 .github/scripts/test-check-test-results.py --mutations" \
    "python3 .github/scripts/test-check-docs-style.py" \
    "python3 .github/scripts/test-check-docs-style.py --mutations" \
    "python3 .github/scripts/test-check-workflow-invariants.py"
  assert_clean_calls
}

# Reads the table of the exit aggregation run, and runs that scenario first
# when this case runs alone.
case_table() {
  local node
  if [ -f "$TMP/cases/exit-aggregation.out" ]; then
    set_case_paths exit-aggregation
    cd "$CASE_DIR"
  else
    run_exit_aggregation
  fi
  node=$(fixture_node_version)
  table_lines "$CASE_DIR.out" >"$CASE_DIR.table"
  {
    printf '%s\n' \
      "- \`python3 .github/scripts/check-docs-style.py\`: exit 0" \
      "- \`python3 .github/scripts/check-install-surface.py\`: exit 0" \
      "- \`bash .github/scripts/check-gate-tool-versions.sh\`: exit 0" \
      "- \`actionlint\`: exit 3" \
      "- \`python3 .github/scripts/check-feature-discipline.py\`: unavailable (cargo: install Rust with rustup from https://rustup.rs)" \
      "- \`python3 .github/scripts/test-check-feature-discipline.py --mutations\`: unavailable (cargo: install Rust with rustup from https://rustup.rs)" \
      "- \`python3 .github/scripts/check-consolidation.py base main\`: exit 0" \
      "- \`python3 .github/scripts/test-check-consolidation.py --mutations\`: exit 0" \
      "- \`python3 .github/scripts/check-serial-order.py\`: exit 0" \
      "- \`python3 .github/scripts/test-check-serial-order.py\`: exit 0" \
      "- \`python3 .github/scripts/test-check-serial-order.py --mutations\`: exit 0" \
      "- \`python3 .github/scripts/check-workflow-invariants.py\`: exit 0" \
      "- \`python3 .github/scripts/test-install-packages.py\`: exit 0" \
      "- \`python3 .github/scripts/test-check-test-results.py\`: exit 0" \
      "- \`python3 .github/scripts/test-check-test-results.py --mutations\`: exit 0" \
      "- \`python3 .github/scripts/test-check-docs-style.py\`: exit 0" \
      "- \`python3 .github/scripts/test-check-docs-style.py --mutations\`: exit 0" \
      "- \`python3 .github/scripts/test-check-workflow-invariants.py\`: exit 0" \
      "- \`.github/scripts/test-mpp-interop.sh\`: not run (--full; needs Node $node and Corepack)" \
      "- \`.github/scripts/test-sdk-v17-interop.sh\`: not run (--full; needs Node $node and Corepack)" \
      "preflight: 16 gates run, 1 failed, 2 unavailable"
  } >"$CASE_DIR.expected-table"
  if ! diff -u "$CASE_DIR.expected-table" "$CASE_DIR.table" >&2; then
    fail "the table differs"
  fi
  # shellcheck disable=SC2016 # The backticks are literal row characters.
  if grep '^- ' "$CASE_DIR.table" |
    grep -vE '^- `[^`]+`: (exit [0-9]+|unavailable \(.+\)|not run \(.+\))$' >&2; then
    fail "a table row has another form"
  fi
  if ! tail -n 1 "$CASE_DIR.table" | grep -qE '^preflight: [0-9]+ gates run, [0-9]+ failed, [0-9]+ unavailable$'; then
    fail "the summary line has another form"
  fi
  assert_clean_calls
}

case_bad_base() {
  local rc=0
  start_case
  "$REAL_BASH" "$SCRIPT_REL" --list --base no-such-ref >"$CASE_DIR.out" 2>&1 || rc=$?
  if [ "$rc" -ne 2 ] || [ "$(cat "$CASE_DIR.out")" != \
    "preflight: cannot find a merge base with no-such-ref; run git fetch origin next or pass --base <ref>" ]; then
    cat "$CASE_DIR.out" >&2
    fail "a bad base exited $rc"
  fi
  rc=0
  "$REAL_BASH" "$SCRIPT_REL" --list --base upstream/next >"$CASE_DIR.out" 2>&1 || rc=$?
  if [ "$rc" -ne 2 ] || [ "$(cat "$CASE_DIR.out")" != \
    "preflight: cannot find a merge base with upstream/next; run git fetch upstream next or pass --base <ref>" ]; then
    cat "$CASE_DIR.out" >&2
    fail "a missing upstream base exited $rc"
  fi
  rc=0
  "$REAL_BASH" "$SCRIPT_REL" --list >"$CASE_DIR.out" 2>&1 || rc=$?
  if [ "$rc" -ne 2 ] || [ "$(cat "$CASE_DIR.out")" != \
    "preflight: cannot find a merge base with next; run git fetch origin next or pass --base <ref>" ]; then
    cat "$CASE_DIR.out" >&2
    fail "a missing default base without upstream exited $rc"
  fi
  git remote add upstream "$CASE_DIR"
  rc=0
  "$REAL_BASH" "$SCRIPT_REL" --list --base next >"$CASE_DIR.out" 2>&1 || rc=$?
  if [ "$rc" -ne 2 ] || [ "$(cat "$CASE_DIR.out")" != \
    "preflight: cannot find a merge base with next; run git fetch origin next or pass --base <ref>" ]; then
    cat "$CASE_DIR.out" >&2
    fail "an explicit next base with upstream exited $rc"
  fi
  git update-ref refs/remotes/origin/next "$(git commit-tree 'HEAD^{tree}' -m unrelated)"
  rc=0
  "$REAL_BASH" "$SCRIPT_REL" --list >"$CASE_DIR.out" 2>&1 || rc=$?
  if [ "$rc" -ne 2 ] || [ "$(cat "$CASE_DIR.out")" != \
    "preflight: cannot find a merge base with origin/next; run git fetch origin next or pass --base <ref>" ]; then
    cat "$CASE_DIR.out" >&2
    fail "an unrelated origin base with upstream exited $rc"
  fi
}

# A fork that copied only main needs next from its configured upstream.
case_missing_next_upstream_hint() {
  local rc=0
  start_case
  git remote add upstream "$CASE_DIR"
  "$REAL_BASH" "$SCRIPT_REL" --list >"$CASE_DIR.out" 2>&1 || rc=$?
  if [ "$rc" -ne 2 ] || [ "$(cat "$CASE_DIR.out")" != \
    "preflight: cannot find a merge base with next; run git fetch upstream next or pass --base <ref>" ]; then
    cat "$CASE_DIR.out" >&2
    fail "a missing default base with upstream exited $rc"
  fi
}

case_malformed_manifest() {
  local rc flags
  start_case
  printf '[\n' >crates/stellar-agent-sep5/Cargo.toml
  edit crates/stellar-agent-sep5/src/lib.rs
  assert_changed crates/stellar-agent-sep5/Cargo.toml
  # The quick list does not reach the package planning, which reads the
  # manifests too.
  for flags in "--list --base main" "--quick --list"; do
    rc=0
    # shellcheck disable=SC2086 # The flags split on spaces by design.
    "$REAL_BASH" "$SCRIPT_REL" $flags >"$CASE_DIR.out" 2>"$CASE_DIR.err" || rc=$?
    if [ "$rc" -ne 2 ] || [ -s "$CASE_DIR.out" ] ||
      ! grep -qF crates/stellar-agent-sep5/Cargo.toml "$CASE_DIR.err" ||
      ! grep -qxF "preflight: cannot read workspace manifests" "$CASE_DIR.err"; then
      cat "$CASE_DIR.out" "$CASE_DIR.err" >&2
      fail "a malformed manifest with $flags exited $rc"
    fi
  done
}

# Runs preflight.sh --list --base main with the flags $2... and writes the
# list to $1. Requires exit 0 and empty stderr.
write_list() {
  local out=$1 rc=0
  shift
  "$REAL_BASH" "$SCRIPT_REL" --list --base main "$@" >"$out" 2>"$CASE_DIR.err" || rc=$?
  if [ "$rc" -ne 0 ] || [ -s "$CASE_DIR.err" ]; then
    cat "$CASE_DIR.err" >&2
    fail "preflight.sh --list --base main $* exited $rc"
  fi
}

# Commits an edit of path $2 on branch $1 from main. The list with the flags
# $3... must have the same bytes with and without the PYTHONPATH in CRLF_PATH.
expect_same_list() {
  local branch=$1 path=$2
  shift 2
  git checkout -q -b "$branch" main
  edit "$path"
  git commit -q -a -m edit
  write_list "$CASE_DIR.expected" "$@"
  PYTHONPATH=$CRLF_PATH write_list "$CASE_DIR.actual" "$@"
  if ! cmp -s "$CASE_DIR.expected" "$CASE_DIR.actual"; then
    diff -u "$CASE_DIR.expected" "$CASE_DIR.actual" >&2 || true
    fail "a Python that prints CRLF changes the list for $path"
  fi
}

# Python on Windows prints CRLF to a text-mode stdout. A sitecustomize.py that
# does the same here must not change what preflight.sh reads from its blocks.
case_crlf_python_output() {
  local CRLF_PATH
  start_case
  mkdir "$CASE_DIR.python"
  cat >"$CASE_DIR.python/sitecustomize.py" <<'PY'
import sys
sys.stdout.reconfigure(newline="\r\n")
PY
  CRLF_PATH="$CASE_DIR.python${PYTHONPATH:+:$PYTHONPATH}"
  PYTHONPATH=$CRLF_PATH python3 -c 'print(1)' >"$CASE_DIR.print"
  printf '1\r\n' | cmp -s - "$CASE_DIR.print" || fail "the emulated Python does not print CRLF"
  expect_same_list workspace Cargo.toml
  expect_same_list package crates/stellar-agent-cli/Cargo.toml --no-suites
  expect_same_list full CONTRIBUTING.md --full
}

# A check-install-surface.py that does not load stops the planner, and the
# message names it.
case_unloadable_install_surface_check() {
  local rc=0
  start_case
  printf 'def is_scanned(:\n' >.github/scripts/check-install-surface.py
  assert_changed .github/scripts/check-install-surface.py
  "$REAL_BASH" "$SCRIPT_REL" --list --base main >"$CASE_DIR.out" 2>"$CASE_DIR.err" || rc=$?
  if [ "$rc" -ne 2 ] || [ -s "$CASE_DIR.out" ] ||
    ! grep -qF "preflight: cannot load .github/scripts/check-install-surface.py: " "$CASE_DIR.err"; then
    cat "$CASE_DIR.out" "$CASE_DIR.err" >&2
    fail "an unloadable install-surface check exited $rc"
  fi
}

case_the_preflight_itself() {
  start_case
  edit .github/scripts/preflight.sh
  expect_list "${ALWAYS[@]}" self-test:test-shell-exit-sentinels.py workflow-invariants self-test:test-check-workflow-invariants.py \
    self-test:test-preflight.sh shellcheck-preflight
}

# The preflight self-test row runs the default suite, then the mutation
# controls, as install-surface.yml does, and a failing mutation run fails the
# row. The bash shim answers both calls, so the real suite never starts.
case_preflight_self_test_run() {
  start_run_case
  edit .github/scripts/preflight.sh
  write_shim "$BIN/shellcheck" shellcheck plain
  echo ".github/scripts/test-preflight.sh --mutations=1" >>"$STATE/status"
  run_preflight
  expect_line "- \`bash .github/scripts/test-preflight.sh && bash .github/scripts/test-preflight.sh --mutations\`: exit 1"
  expect_end 1 "preflight: 13 gates run, 1 failed, 2 unavailable"
  expect_calls "python3 .github/scripts/check-docs-style.py" "python3 .github/scripts/check-install-surface.py" \
    "bash .github/scripts/check-gate-tool-versions.sh" \
    "python3 .github/scripts/check-consolidation.py base main" \
    "python3 .github/scripts/test-check-consolidation.py --mutations" \
    "python3 .github/scripts/check-serial-order.py" \
    "python3 .github/scripts/test-check-serial-order.py" \
    "python3 .github/scripts/test-check-serial-order.py --mutations" \
    "python3 .github/scripts/check-workflow-invariants.py" "python3 .github/scripts/test-check-workflow-invariants.py" \
    "bash .github/scripts/test-preflight.sh" "bash .github/scripts/test-preflight.sh --mutations" \
    "python3 .github/scripts/test-shell-exit-sentinels.py" \
    "shellcheck -s bash .github/scripts/preflight.sh .github/scripts/test-preflight.sh"
  assert_clean_calls

  # A failing default suite fails the row and skips the mutation controls,
  # as the bash -e step of install-surface.yml stops.
  CASE_NAME="$CASE_NAME-first"
  start_run_case
  edit .github/scripts/preflight.sh
  write_shim "$BIN/shellcheck" shellcheck plain
  echo ".github/scripts/test-preflight.sh=1" >>"$STATE/status"
  run_preflight
  expect_line "- \`bash .github/scripts/test-preflight.sh && bash .github/scripts/test-preflight.sh --mutations\`: exit 1"
  expect_end 1 "preflight: 13 gates run, 1 failed, 2 unavailable"
  expect_calls "python3 .github/scripts/check-docs-style.py" "python3 .github/scripts/check-install-surface.py" \
    "bash .github/scripts/check-gate-tool-versions.sh" \
    "python3 .github/scripts/check-consolidation.py base main" \
    "python3 .github/scripts/test-check-consolidation.py --mutations" \
    "python3 .github/scripts/check-serial-order.py" \
    "python3 .github/scripts/test-check-serial-order.py" \
    "python3 .github/scripts/test-check-serial-order.py --mutations" \
    "python3 .github/scripts/check-workflow-invariants.py" "python3 .github/scripts/test-check-workflow-invariants.py" \
    "bash .github/scripts/test-preflight.sh" \
    "python3 .github/scripts/test-shell-exit-sentinels.py" \
    "shellcheck -s bash .github/scripts/preflight.sh .github/scripts/test-preflight.sh"
  assert_clean_calls
}

case_registry_completeness() {
  start_case
  check_registry_completeness "$CASE_DIR" || fail "the registry differs from the test files of the fixture"
  cp -R "$CASE_DIR" "$CASE_DIR-extra"
  : >"$CASE_DIR-extra/.github/scripts/test-extra.py"
  if check_registry_completeness "$CASE_DIR-extra" 2>/dev/null; then
    fail "an unregistered test-extra.py passed"
  fi
  cp -R "$CASE_DIR" "$CASE_DIR-missing"
  rm "$CASE_DIR-missing/.github/scripts/test-compare-crate-sums.py"
  if check_registry_completeness "$CASE_DIR-missing" 2>/dev/null; then
    fail "a registration for a missing file passed"
  fi
}

case_drift() {
  start_case
  check_drift "$CASE_DIR" || fail "the registry differs from the workflows"
}

# Each drift case edits the workflow copy of the fixture, never the tree's
# copy.
case_drift_new_step() {
  start_case
  replace_line .github/workflows/ci.yml "        run: cargo fmt --all -- --check" \
    "        run: cargo fmt --all -- --check" "      - name: Check spelling" "        run: cargo xyz"
  expect_drift "$CASE_DIR" \
    "drift: ci.yml job fmt: step 'Check spelling' runs a command without a registry entry" \
    "drift: ci.yml job fmt: 2 steps run a command, and the registry and the not-carried list name 1"
}

case_drift_unnamed_step() {
  local line
  start_case
  replace_line .github/workflows/ci.yml "        run: cargo fmt --all -- --check" \
    "        run: cargo fmt --all -- --check" "      - run: cargo xyz"
  line=$(grep -nxF -- "      - run: cargo xyz" .github/workflows/ci.yml | cut -d : -f 1)
  expect_drift "$CASE_DIR" \
    "drift: ci.yml job fmt: the step at line $line runs a command and has no name" \
    "drift: ci.yml job fmt: 2 steps run a command, and the registry and the not-carried list name 1"
}

case_drift_removed_step() {
  start_case
  replace_line .github/workflows/ci.yml "      - name: Check formatting"
  replace_line .github/workflows/ci.yml "        run: cargo fmt --all -- --check"
  expect_drift "$CASE_DIR" \
    "drift: ci.yml job fmt: no step 'Check formatting' (registry entry fmt)" \
    "drift: ci.yml job fmt: 0 steps run a command, and the registry and the not-carried list name 1"
}

# Each doctest row names its CI step, so a renamed step fails the check.
case_drift_doctest() {
  start_case
  replace_line .github/workflows/ci.yml "      - name: Run the offline doctests" "      - name: Run the doctests"
  replace_line .github/workflows/ci.yml "      - name: Run the feature-on doctests" "      - name: Run the feature-on doc tests"
  expect_drift "$CASE_DIR" \
    "drift: ci.yml job test-extra: no step 'Run the offline doctests' (registry entry doctest)" \
    "drift: ci.yml job feature-on-test-extra: no step 'Run the feature-on doctests' (registry entry feature-on:doctest)"
}

case_drift_renamed_step() {
  start_case
  replace_line .github/workflows/ci.yml "      - name: Check formatting" "      - name: Check the formatting"
  expect_drift "$CASE_DIR" \
    "drift: ci.yml job fmt: step 'Check the formatting' runs a command without a registry entry" \
    "drift: ci.yml job fmt: no step 'Check formatting' (registry entry fmt)"
}

case_install_hint() {
  local pin hint missing system
  start_case
  pin=$(awk '$1 == "tool:" && $2 ~ /^cargo-machete@/ { sub(/^cargo-machete@/, "", $2); print $2 }' .github/workflows/ci.yml)
  [ -n "$pin" ] || fail "ci.yml pins no cargo-machete version"
  hint=$(hint_of cargo-machete)
  case "$hint" in
    *" $pin") ;;
    *) fail "the hint '$hint' does not end in the pinned version $pin" ;;
  esac
  sed "s/cargo-machete@$pin/cargo-machete@9.9.9/" .github/workflows/ci.yml >"$CASE_DIR.ci"
  cp "$CASE_DIR.ci" .github/workflows/ci.yml
  grep -q 'tool: cargo-machete@9.9.9' .github/workflows/ci.yml || fail "the pin edit was not applied"
  hint=$(hint_of cargo-machete)
  case "$hint" in
    *" 9.9.9") ;;
    *) fail "the hint '$hint' does not follow the pin to 9.9.9" ;;
  esac
  mkdir "$CASE_DIR.uname"
  printf '#!%s\necho Linux\n' "$REAL_BASH" >"$CASE_DIR.uname/uname"
  chmod +x "$CASE_DIR.uname/uname"
  hint=$(PATH="$CASE_DIR.uname" hint_of yaml)
  # shellcheck disable=SC2016 # The hint keeps $PWD and $PATH for the reader's shell.
  [ "$hint" = 'python3 -m venv .venv && .venv/bin/python -m pip install --require-hashes -r .github/scripts/workflow-check-requirements.txt && export PATH=$PWD/.venv/bin:$PATH' ] ||
    fail "the PyYAML hint '$hint' is not the virtual-environment command"
  for system in MINGW64_NT-10.0-26300-ARM64 MSYS_NT-10.0-26300-ARM64 CLANGARM64_NT-10.0-26300-ARM64; do
    printf '#!%s\necho %s\n' "$REAL_BASH" "$system" >"$CASE_DIR.uname/uname"
    hint=$(PATH="$CASE_DIR.uname" hint_of yaml)
    # shellcheck disable=SC2016 # The hint keeps $PWD and $PATH for the reader's shell.
    [ "$hint" = 'python3 -m venv .venv && .venv/Scripts/python.exe -m pip install --require-hashes -r .github/scripts/workflow-check-requirements.txt && cp .venv/Scripts/python.exe .venv/Scripts/python3.exe && export PATH=$PWD/.venv/Scripts:$PATH' ] ||
      fail "the PyYAML hint '$hint' for uname '$system' is not the Scripts command"
  done
  # shellcheck disable=SC2016 # The inner shell expands its own variables.
  missing=$("$REAL_BASH" -c '
    . "$1"
    load_registry
    for list in "${REG_REQ[@]}"; do
      IFS=,
      for requirement in $list; do
        if [ "$requirement" != - ] && [ -z "$(install_hint "$requirement")" ]; then
          echo "$requirement"
        fi
      done
    done
  ' requirements "$SCRIPT_REL")
  [ -z "$missing" ] || fail "no install hint for: $missing"
}

# Starts a --full run on a branch that changes only Markdown, with stale
# reports of both coverage configurations in the work tree and cargo
# answering from the status lines $@, each 0 by default.
run_full_with_stale_coverage() {
  local status
  start_run_case
  edit CONTRIBUTING.md
  write_shim "$BIN/cargo" cargo cargo
  for status in "$@"; do
    echo "$status" >>"$STATE/status"
  done
  printf '{"stale": true}\n' >cov-feature-on.json
  printf '{"stale": true}\n' >cov-feature-off.json
  cp cov-feature-off.json "$CASE_DIR.stale"
  run_preflight --full
}

case_coverage_suppression() {
  local coverage floors
  coverage=$(registry_row coverage | cut -f 2)
  floors=$(registry_row coverage-floors | cut -f 2)
  run_full_with_stale_coverage "cargo llvm-cov=1"
  [ "$RUN_RC" -eq 1 ] || fail "the run exited $RUN_RC"
  expect_line "- \`$coverage\`: exit 1"
  expect_line "- \`$floors\`: not run (no coverage file from this run)"
  record_gate_calls
  grep -qxF -- "$(command_record "$coverage")" "$CASE_DIR.calls" || fail "coverage did not run"
  if grep -qxF -- "$(command_record "$floors")" "$CASE_DIR.calls"; then
    fail "check-coverage.py ran"
  fi
  cmp -s cov-feature-off.json "$CASE_DIR.stale" || fail "cov-feature-off.json changed"
  floors=$(registry_row coverage-floors:feature-on | cut -f 2)
  coverage=$(registry_row coverage:feature-on | cut -f 2)
  expect_line "- \`$floors\`: not run (no coverage file from this run)"
  cmp -s cov-feature-on.json "$CASE_DIR.stale" || fail "feature-on stale report changed"
  assert_clean_calls
}

# A passing coverage run writes cov-feature-off.json, and coverage-floors
# runs right after it; the feature-on pair does the same with its report.
case_coverage_written() {
  local coverage floors first second
  coverage=$(registry_row coverage | cut -f 2)
  floors=$(registry_row coverage-floors | cut -f 2)
  run_full_with_stale_coverage
  expect_line "- \`$coverage\`: exit 0"
  expect_line "- \`$floors\`: exit 0"
  # The controlled PATH lacks actionlint, shellcheck, jq, and the archive and
  # Node tools, so their gates are unavailable and the run exits 1. No gate
  # fails.
  [ "$RUN_RC" -eq 1 ] || fail "the run exited $RUN_RC, expected 1"
  if ! tail -n 1 "$CASE_DIR.out" | grep -qE '^preflight: [0-9]+ gates run, 0 failed, [1-9][0-9]* unavailable$'; then
    tail -n 1 "$CASE_DIR.out" >&2
    fail "the summary line does not show 0 failed and unavailable gates"
  fi
  grep -qxF '{"written by": "the cargo shim"}' cov-feature-off.json || fail "coverage did not write cov-feature-off.json"
  record_gate_calls
  first=$(grep -nxF -- "$(command_record "$coverage")" "$CASE_DIR.calls" | cut -d : -f 1)
  second=$(grep -nxF -- "$(command_record "$floors")" "$CASE_DIR.calls" | cut -d : -f 1)
  if [ -z "$first" ] || [ "$second" != "$((first + 1))" ]; then
    cat "$CASE_DIR.calls" >&2
    fail "coverage-floors did not run right after coverage"
  fi
  floors=$(registry_row coverage-floors:feature-on | cut -f 2)
  coverage=$(registry_row coverage:feature-on | cut -f 2)
  expect_line "- \`$coverage\`: exit 0"
  expect_line "- \`$floors\`: exit 0"
  grep -qxF '{"written by": "the cargo shim"}' cov-feature-on.json || fail "feature-on coverage did not write its report"
  assert_clean_calls
}

case_coverage_unavailable() {
  local coverage floors
  coverage=$(registry_row coverage | cut -f 2)
  floors=$(registry_row coverage-floors | cut -f 2)
  run_full_with_stale_coverage "cargo llvm-cov --version=1"
  [ "$RUN_RC" -eq 1 ] || fail "the run exited $RUN_RC"
  if ! grep -qF -- "- \`$coverage\`: unavailable (cargo-llvm-cov: " "$CASE_DIR.out"; then
    cat "$CASE_DIR.out" >&2
    fail "the coverage row is not unavailable"
  fi
  expect_line "- \`$floors\`: not run (no coverage file from this run)"
  record_gate_calls
  grep -qxF -- "$(command_record "cargo llvm-cov --version")" "$CASE_DIR.calls" ||
    fail "the cargo-llvm-cov probe did not run"
  if grep -qxF -- "$(command_record "$coverage")" "$CASE_DIR.calls" ||
    grep -qxF -- "$(command_record "$floors")" "$CASE_DIR.calls"; then
    fail "a coverage command ran"
  fi
  cmp -s cov-feature-off.json "$CASE_DIR.stale" || fail "cov-feature-off.json changed"
  floors=$(registry_row coverage-floors:feature-on | cut -f 2)
  coverage=$(registry_row coverage:feature-on | cut -f 2)
  expect_line "- \`$floors\`: not run (no coverage file from this run)"
  cmp -s cov-feature-on.json "$CASE_DIR.stale" || fail "feature-on stale report changed"
  assert_clean_calls
}

# Without cargo-nextest both measurements are unavailable, so neither floor
# reads the stale reports, and no coverage command runs.
case_coverage_nextest_unavailable() {
  local id coverage floors
  run_full_with_stale_coverage "cargo nextest --version=1"
  [ "$RUN_RC" -eq 1 ] || fail "the run exited $RUN_RC"
  record_gate_calls
  grep -qxF -- "$(command_record "cargo nextest --version")" "$CASE_DIR.calls" ||
    fail "the cargo-nextest probe did not run"
  for id in coverage coverage:feature-on; do
    coverage=$(registry_row "$id" | cut -f 2)
    floors=$(registry_row "${id/coverage/coverage-floors}" | cut -f 2)
    if ! grep -qF -- "- \`$coverage\`: unavailable (cargo-nextest: cargo install --locked cargo-nextest --version " "$CASE_DIR.out"; then
      cat "$CASE_DIR.out" >&2
      fail "the $id row is not unavailable for cargo-nextest"
    fi
    expect_line "- \`$floors\`: not run (no coverage file from this run)"
    if grep -qxF -- "$(command_record "$coverage")" "$CASE_DIR.calls" ||
      grep -qxF -- "$(command_record "$floors")" "$CASE_DIR.calls"; then
      fail "a $id command ran"
    fi
  done
  cmp -s cov-feature-off.json "$CASE_DIR.stale" || fail "cov-feature-off.json changed"
  cmp -s cov-feature-on.json "$CASE_DIR.stale" || fail "cov-feature-on.json changed"
  assert_clean_calls
}

# The cargo-nextest hint reads CI's reference pin, not the coverage pins.
case_nextest_install_hint() {
  local pin hint
  start_case
  pin=$(awk '$1 == "tool:" && $2 ~ /^cargo-nextest@/ { sub(/^cargo-nextest@/, "", $2); print $2; exit }' .github/workflows/ci.yml)
  [ -n "$pin" ] || fail "ci.yml pins no cargo-nextest version"
  hint=$(hint_of cargo-nextest)
  [ "$hint" = "cargo install --locked cargo-nextest --version $pin" ] || fail "the hint '$hint' is not the pinned install"
  sed "s/cargo-nextest@$pin/cargo-nextest@9.9.9/" .github/workflows/coverage.yml >"$CASE_DIR.coverage"
  cp "$CASE_DIR.coverage" .github/workflows/coverage.yml
  grep -q 'tool: cargo-nextest@9.9.9' .github/workflows/coverage.yml || fail "the coverage pin edit was not applied"
  hint=$(hint_of cargo-nextest)
  [ "$hint" = "cargo install --locked cargo-nextest --version $pin" ] || fail "the hint '$hint' follows a coverage pin"
  sed "s/cargo-nextest@$pin/cargo-nextest@9.9.8/" .github/workflows/ci.yml >"$CASE_DIR.ci"
  cp "$CASE_DIR.ci" .github/workflows/ci.yml
  hint=$(hint_of cargo-nextest)
  [ "$hint" = "cargo install --locked cargo-nextest --version 9.9.8" ] || fail "the hint '$hint' does not follow the CI pin"
}

# On a Linux host without libudev, release-shape is unavailable with the
# install command, and check-host.sh does not run.
case_release_shape_libudev() {
  local host
  start_run_case
  edit CONTRIBUTING.md
  write_shim "$BIN/cargo" cargo cargo
  printf '#!%s\necho Linux\n' "$REAL_BASH" >"$BIN/uname"
  printf '#!%s\nexit 1\n' "$REAL_BASH" >"$BIN/pkg-config"
  chmod +x "$BIN/uname" "$BIN/pkg-config"
  run_preflight --full
  host=$(registry_row release-shape | cut -f 2)
  expect_line "- \`$host\`: unavailable (libudev: apt-get install libudev-dev pkg-config)"
  assert_clean_calls
}

case_coverage_off_only_fails() {
  local floors on_floors
  run_full_with_stale_coverage "cargo llvm-cov:feature-off=1"
  floors=$(registry_row coverage-floors | cut -f 2)
  on_floors=$(registry_row coverage-floors:feature-on | cut -f 2)
  expect_line "- \`$floors\`: not run (no coverage file from this run)"
  expect_line "- \`$on_floors\`: exit 0"
  assert_clean_calls
}

case_coverage_on_only_fails() {
  local floors on_floors
  run_full_with_stale_coverage "cargo llvm-cov:feature-on=1"
  floors=$(registry_row coverage-floors | cut -f 2)
  on_floors=$(registry_row coverage-floors:feature-on | cut -f 2)
  expect_line "- \`$floors\`: exit 0"
  expect_line "- \`$on_floors\`: not run (no coverage file from this run)"
  assert_clean_calls
}

MUTATION_CONTROLS="nextest-config changelog-fragments changelog-workflow changelog-registry rename-source untracked-paths dev-dependencies target-dependencies unique-gates failed-gate unavailable-gate fresh-coverage next-before-main-base local-next-base missing-next-upstream-hint publish-evidence-workflow publish-evidence-provenance publish-evidence-sums publish-evidence-fixture publish-evidence-jq"
MUTATION_CONTROLS+=" remote-web remote-web-deleted remote-non-web build-path build-workspace build-renamed target-build-path target-build-workspace target-build-renamed quick-selection quick-return quick-order quick-base quick-changed quick-full-conflict quick-base-conflict feature-discipline-fetch"
MUTATION_CONTROLS+=" build-renamed-direct build-renamed-inherited target-build-renamed-direct target-build-renamed-inherited quick-stderr quick-base-main-conflict quick-full-first-conflict"
MUTATION_CONTROLS+=" skill-source-selection skill-plugin-selection skill-archive-selection"
MUTATION_CONTROLS+=" welcome-mutations welcome-shim changelog-invariants"
MUTATION_CONTROLS+=" production-helper install-helper results-helper production-proof-selection"
MUTATION_CONTROLS+=" serial-source-selection serial-normal-selection serial-mutation-selection sentinel-selection sentinel-deleted-marker sentinel-deleted-wasm take-normal-selection take-mutation-selection take-self-selection"
MUTATION_CONTROLS+=" archive-list-status"
MUTATION_CONTROLS+=" nextest-probe nextest-hint nextest-requirement"
MUTATION_CONTROLS+=" no-suites-flag no-suites-doctest no-suites-friendbot no-suites-coverage full-doctests no-suites-library"
MUTATION_CONTROLS+=" library-table library-implicit library-autolib doctest-features doctest-mainnet-write doctest-narrowing"
MUTATION_CONTROLS+=" machete-selection doctest-row feature-on-doctest-row"
MUTATION_CONTROLS+=" feature-on-doctest-narrowing doctest-no-features feature-on-doctest-no-features"

# Prints the existing case that pins mutation control $1, then the message of
# the assertion that must end the case log on the mutant.
mutation_case() {
  local differs="the list differs from the expected gates with base main"
  local end="the run exited 0, expected 1 with the last line 'preflight:" floors
  local end1="the run exited 1, expected 1 with the last line 'preflight:"
  case "$1" in
    archive-list-status) echo 'skill-archive-list-failed AssertionError: failed archive listing accepted' ;;
    nextest-probe) echo 'coverage-nextest-unavailable the cargo-nextest probe did not run' ;;
    no-suites-flag | no-suites-doctest | no-suites-friendbot) echo "no-suites-workspace $differs" ;;
    no-suites-coverage) echo "no-suites-full $differs" ;;
    full-doctests) echo "full $differs" ;;
    no-suites-library | library-autolib) echo "no-suites-no-library $differs" ;;
    library-table | library-implicit | doctest-features | doctest-mainnet-write) echo "no-suites-features $differs" ;;
    doctest-narrowing | feature-on-doctest-narrowing) echo "no-suites-libraries $differs" ;;
    doctest-no-features | feature-on-doctest-no-features) echo "no-suites-featureless $differs" ;;
    machete-selection) echo "one-crate $differs" ;;
    doctest-row | feature-on-doctest-row) echo "drift the registry differs from the workflows" ;;
    nextest-hint) echo "nextest-install-hint the hint '' is not the pinned install" ;;
    nextest-requirement) echo 'coverage-nextest-unavailable the coverage row is not unavailable for cargo-nextest' ;;
    serial-source-selection) echo 'serial-inputs maintenance input .github/scripts/check-serial-order.py must select serial-order exactly once' ;;
    serial-normal-selection) echo 'serial-inputs maintenance input .github/scripts/check-serial-order.py must select self-test:test-check-serial-order.py exactly once' ;;
    serial-mutation-selection) echo 'serial-inputs maintenance input .github/scripts/check-serial-order.py must select self-test:test-check-serial-order.py-mutations exactly once' ;;
    sentinel-selection) echo 'sentinel-inputs maintenance input .github/scripts/package-skill.sh must select self-test:test-shell-exit-sentinels.py exactly once' ;;
    sentinel-deleted-marker | sentinel-deleted-wasm) echo "deleted-self-test $differs" ;;
    take-normal-selection) echo 'take-inputs maintenance input .github/workflows/take.yml must select self-test:test-take-workflow.py exactly once' ;;
    take-mutation-selection) echo 'take-inputs maintenance input .github/workflows/take.yml must select self-test:test-take-workflow.py-mutations exactly once' ;;
    take-self-selection) echo 'take-inputs maintenance input .github/scripts/test-take-workflow.py must select self-test:test-take-workflow.py-mutations exactly once' ;;
    welcome-mutations) echo "welcome-mutations the run printed no line '- \`python3 .github/scripts/test-welcome-workflow.py --mutations\`: exit 0'" ;;
    welcome-shim) echo "welcome-mutations the run printed no line '- \`python3 .github/scripts/test-welcome-workflow.py --mutations\`: exit 1'" ;;
    changelog-invariants) echo "changelog-only-script $differs" ;;
    production-helper | install-helper | results-helper) echo "$1 $differs" ;;
    production-proof-selection) echo "production-helper $differs" ;;
    skill-source-selection | skill-archive-selection) echo "skill $differs" ;;
    skill-plugin-selection) echo "skill-plugin $differs" ;;
    remote-web | remote-web-deleted | remote-non-web | build-path | build-workspace | build-renamed | target-build-path | target-build-workspace | target-build-renamed)
      echo "$1 $differs" ;;
    build-renamed-direct | build-renamed-inherited) echo "build-renamed $differs" ;;
    target-build-renamed-direct | target-build-renamed-inherited) echo "target-build-renamed $differs" ;;
    quick-selection | quick-return) echo "quick-dirty quick rows differ" ;;
    quick-stderr) echo "quick-clean quick list exited 0" ;;
    quick-order) echo "quick-clean quick rows differ" ;;
    quick-base | quick-changed) echo "quick-clean quick list exited 2" ;;
    quick-full-conflict | quick-base-conflict | quick-base-main-conflict | quick-full-first-conflict)
      echo "$1 quick conflict did not print usage and exit 2" ;;
    feature-discipline-fetch)
      # shellcheck disable=SC2016 # The backticks are literal table characters.
      echo 'feature-discipline-success the run printed no line '\''- `python3 .github/scripts/check-feature-discipline.py`: exit 0'\''' ;;
    next-before-main-base) echo "next-before-main-base the default base is upstream/main, expected upstream/next" ;;
    local-next-base) echo "local-next-base the default base is main, expected next" ;;
    missing-next-upstream-hint) echo "missing-next-upstream-hint a missing default base with upstream exited 2" ;;
    changelog-fragments) echo "changelog-fragments $differs" ;;
    nextest-config) echo "nextest-config $differs" ;;
    changelog-workflow) echo "changelog-selection $differs" ;;
    changelog-registry) echo "changelog-registry changelog registry differs from workflow commands" ;;
    publish-evidence-workflow | publish-evidence-provenance | publish-evidence-sums | publish-evidence-fixture) echo "$1 $differs" ;;
    publish-evidence-jq) echo "publish-evidence-jq the publish evidence registry row must require jq" ;;
    rename-source) echo "committed-cross-scope-rename $differs" ;;
    untracked-paths) echo "untracked-test-file $differs" ;;
    dev-dependencies) echo "dev-dependency-edge $differs" ;;
    target-dependencies) echo "target-specific-edge $differs" ;;
    unique-gates) echo "duplicate-triggers $differs" ;;
    failed-gate) echo "exit-aggregation $end1 16 gates run, 1 failed, 2 unavailable'" ;;
    unavailable-gate) echo "unavailable-tool $end 13 gates run, 0 failed, 3 unavailable'" ;;
    fresh-coverage)
      floors=$(registry_row coverage-floors | cut -f 2)
      echo "coverage-suppression the run printed no line '- \`$floors\`:" \
        "not run (no coverage file from this run)'" ;;
    *) return 1 ;;
  esac
}

# Applies mutation control $1 to the preflight script $2; each edit matches
# exactly one line.
# shellcheck disable=SC2016
apply_mutation() {
  local file=$2
  case "$1" in
    nextest-probe)
      replace_line "$file" '      cargo-llvm-cov | cargo-machete | cargo-deny | cargo-nextest)' \
        '      cargo-llvm-cov | cargo-machete | cargo-deny)' ;;
    nextest-hint)
      replace_line "$file" '    cargo-machete | cargo-deny | cargo-nextest)' '    cargo-machete | cargo-deny)' ;;
    no-suites-flag)
      replace_line "$file" '        no_suites=1' '        no_suites=0' ;;
    no-suites-doctest)
      replace_line "$file" '          find_gate "${id%test}doctest"' '          find_gate "$id"' ;;
    no-suites-friendbot)
      replace_line "$file" '      1:test-support-friendbot) ;;' ;;
    no-suites-coverage)
      replace_line "$file" '      1:coverage | 1:coverage-floors | 1:coverage:feature-on | 1:coverage-floors:feature-on) ;;' ;;
    full-doctests)
      replace_line "$file" '      0:doctest | 0:feature-on:doctest) ;;' ;;
    no-suites-library)
      replace_line "$file" '      LIBRARY_DOCTESTS=0' '      :' ;;
    library-table)
      replace_line "$file" '    return "lib" in manifest or (package.get("autolib") is not False' \
        '    return (package.get("autolib") is not False' ;;
    library-implicit)
      replace_line "$file" '                                 and pathlib.Path(member, "src/lib.rs").is_file())' \
        '                                 and False)' ;;
    library-autolib)
      replace_line "$file" '    return "lib" in manifest or (package.get("autolib") is not False' \
        '    return "lib" in manifest or (True' ;;
    doctest-features)
      replace_line "$file" '    doc_features = [feature for feature in offline_features if feature in library_declared]' \
        '    doc_features = [feature for feature in offline_features if feature in declared]' ;;
    doctest-mainnet-write)
      replace_line "$file" '    on_doc_features = (["mainnet-write"] if "mainnet-write" in library_declared else []) + doc_features' \
        '    on_doc_features = (["mainnet-write"] if "mainnet-write" in declared else []) + doc_features' ;;
    doctest-narrowing)
      replace_line "$file" '      REG_CMD[GATE]=$doctest' '      :' ;;
    feature-on-doctest-narrowing)
      replace_line "$file" '      REG_CMD[GATE]=$on_doctest' '      :' ;;
    doctest-no-features)
      replace_line "$file" '                     + (["--features", ",".join(doc_features)] if doc_features else []) + ["--doc"]))' \
        '                     + ["--features", ",".join(doc_features)] + ["--doc"]))' ;;
    feature-on-doctest-no-features)
      replace_line "$file" '                     + (["--features", ",".join(on_doc_features)] if on_doc_features else []) + ["--doc"]))' \
        '                     + ["--features", ",".join(on_doc_features)] + ["--doc"]))' ;;
    machete-selection)
      replace_line "$file" '      select_gate machete' '      :' ;;
    doctest-row)
      replace_line "$file" $'doctest\tcargo test --workspace --no-default-features --features $OFFLINE_FEATURES --doc\tcargo\tci.yml\ttest-extra\tRun the offline doctests' ;;
    feature-on-doctest-row)
      replace_line "$file" $'feature-on:doctest\tcargo test --workspace --features mainnet-write,$OFFLINE_FEATURES --doc\tcargo\tci.yml\tfeature-on-test-extra\tRun the feature-on doctests' ;;
    nextest-requirement)
      replace_line "$file" $'coverage\tcargo llvm-cov nextest --profile ci --workspace --no-default-features --features $OFFLINE_FEATURES --json --summary-only --output-path cov-feature-off.json\tcargo,cargo-llvm-cov,cargo-nextest\tcoverage.yml\tcoverage-off\tMeasure offline line coverage' \
        $'coverage\tcargo llvm-cov nextest --profile ci --workspace --no-default-features --features $OFFLINE_FEATURES --json --summary-only --output-path cov-feature-off.json\tcargo,cargo-llvm-cov\tcoverage.yml\tcoverage-off\tMeasure offline line coverage' ;;
    archive-list-status)
      replace_line "${file%preflight.sh}package-skill.sh" '  archive_entries=$(zipinfo -1 "$WORK/first.zip")' \
        '  archive_entries=$(zipinfo -1 "$WORK/first.zip") || true' ;;
    serial-source-selection)
      replace_line "$file" '      select_gate serial-order' '      :' ;;
    serial-normal-selection)
      replace_line "$file" '      select_gate self-test:test-check-serial-order.py' '      :' ;;
    serial-mutation-selection)
      replace_line "$file" '      select_gate self-test:test-check-serial-order.py-mutations' '      :' ;;
    sentinel-selection)
      replace_line "$file" '      select_gate self-test:test-shell-exit-sentinels.py ;;' '      : ;;' ;;
    sentinel-deleted-marker)
      replace_line "$file" '    .github/scripts/test-check-binary-marker.sh | .github/scripts/test-shell-exit-sentinels.py)' \
        '    .github/scripts/test-check-binary-marker.sh | .github/scripts/test-shell-exit-sentinels.py) select_gate self-test:test-shell-exit-sentinels.py' ;;
    sentinel-deleted-wasm)
      replace_line "$file" '    .github/scripts/test-rebuild-vendored-wasm.sh)' \
        '    .github/scripts/test-rebuild-vendored-wasm.sh) select_gate self-test:test-shell-exit-sentinels.py' ;;
    take-normal-selection)
      replace_line "$file" '      select_gate self-test:test-take-workflow.py' '      :' ;;
    take-mutation-selection)
      replace_line "$file" '      select_gate self-test:test-take-workflow.py-mutations ;;' '      : ;;' ;;
    take-self-selection)
      replace_line "$file" '        select_gate self-test:test-take-workflow.py-mutations' '        :' ;;
    welcome-mutations)
      replace_line "$file" '        select_gate self-test:test-welcome-workflow.py-mutations' '        :' ;;
    welcome-shim) : ;;
    changelog-invariants)
      replace_line "$file" 'INVARIANT_WORKFLOWS="release publish notarize-smoke labels stale triage triage-review triage-sweep welcome coverage release-rehearsal ci vendored-wasm testnet install-surface take changelog"' \
        'INVARIANT_WORKFLOWS="release publish notarize-smoke labels stale triage triage-review triage-sweep welcome coverage release-rehearsal ci vendored-wasm testnet install-surface take"' ;;
    production-helper)
      replace_line "$file" '    .github/scripts/check-production-surface.py) select_gate self-test:test-check-production-surface.py ;;' \
        '    .github/scripts/check-production-surface.py) : ;;' ;;
    install-helper)
      replace_line "$file" '    .github/scripts/install-packages.sh) select_gate self-test:test-install-packages.py ;;' \
        '    .github/scripts/install-packages.sh) : ;;' ;;
    results-helper)
      replace_line "$file" '    .github/scripts/check-test-results.py)' '    .github/scripts/absent.py)' ;;
    production-proof-selection)
      replace_line "$file" '    .github/scripts/check-production-surface.py) select_gate production-surface ;;' \
        '    .github/scripts/check-production-surface.py) : ;;' ;;
    skill-source-selection)
      replace_line "$file" '    skills/* | .claude-plugin/*) select_gate skill-source ;;' \
        '    .claude-plugin/*) select_gate skill-source ;;' ;;
    skill-plugin-selection)
      replace_line "$file" '    skills/* | .claude-plugin/*) select_gate skill-source ;;' \
        '    skills/*) select_gate skill-source ;;' ;;
    skill-archive-selection)
      replace_line "$file" '    skills/* | .claude-plugin/*) select_gate skill-source ;;' \
        '    skills/* | .claude-plugin/*) select_gate package-skill ;;' ;;
    remote-web | remote-web-deleted)
      replace_line "$file" '    crates/stellar-agent-webauthn-bridge/src/web/* | crates/stellar-agent-approval-remote/src/web/*)' \
        '    crates/stellar-agent-webauthn-bridge/src/web/*)' ;;
    remote-non-web)
      replace_line "$file" '    crates/stellar-agent-webauthn-bridge/src/web/* | crates/stellar-agent-approval-remote/src/web/*)' \
        '    crates/stellar-agent-webauthn-bridge/src/web/* | crates/stellar-agent-approval-remote/src/*)' ;;
    build-path | build-workspace | build-renamed)
      replace_line "$file" '    yield manifest.get("build-dependencies", {})' ;;
    target-build-path | target-build-workspace | target-build-renamed)
      replace_line "$file" '        yield platform.get("build-dependencies", {})' ;;
    build-renamed-direct | target-build-renamed-direct)
      replace_line "$file" '        return names.get(posixpath.normpath(posixpath.join(member, entry["path"])))' \
        '        return None' ;;
    build-renamed-inherited | target-build-renamed-inherited)
      replace_line "$file" '        return names.get(posixpath.normpath(inherited["path"]))' \
        '        return None' ;;
    quick-selection)
      replace_line "$file" '  if [ "$quick" -eq 1 ]; then' '  BASE=main; collect_changed_set; if false; then' ;;
    quick-return)
      replace_line "$file" '    return' '    BASE=main; collect_changed_set' ;;
    quick-stderr)
      replace_line "$file" '  load_registry' '  echo "quick stderr mutation" >&2; load_registry' ;;
    quick-order)
      replace_line "$file" '    SELECTED_POSITIONS=$(printf '\''%s'\'' "$SELECTED" | sort -nu)' \
        '    SELECTED_POSITIONS=$(printf '\''%s'\'' "$SELECTED" | sort -rnu)' ;;
    quick-base)
      replace_line "$file" '  load_registry' '  resolve_base; load_registry' ;;
    quick-changed)
      replace_line "$file" '  load_registry' '  collect_changed_set; load_registry' ;;
    quick-full-conflict | quick-full-first-conflict)
      replace_line "$file" '  if [ "$quick" -eq 1 ] && { [ "$full" -eq 1 ] || [ "$base_given" -eq 1 ]; }; then' \
        '  if [ "$quick" -eq 1 ] && [ "$base_given" -eq 1 ]; then' ;;
    quick-base-conflict | quick-base-main-conflict)
      replace_line "$file" '        base_given=1' '        base_given=0' ;;
    feature-discipline-fetch)
      replace_line "$file" $'feature-discipline\tpython3 .github/scripts/check-feature-discipline.py\tcargo,yaml\tci.yml\tfeature-discipline\tCheck feature discipline and assertions' \
        $'feature-discipline\tcargo fetch --locked && python3 .github/scripts/check-feature-discipline.py\tcargo,yaml\tci.yml\tfeature-discipline\tCheck feature discipline and assertions' ;;
    next-before-main-base)
      replace_line "$file" '      BASE=upstream/next' '      BASE=upstream/main' ;;
    local-next-base)
      replace_line "$file" '    BASE=next' '    BASE=main' ;;
    missing-next-upstream-hint)
      replace_line "$file" '        git remote get-url upstream >/dev/null 2>&1; }; then' \
        '        false; }; then' ;;
    changelog-fragments)
      replace_line "$file" '    changelog.d/* | .github/scripts/changelog.py | .github/scripts/test-changelog.py) select_gate changelog ;;' \
        '    .github/scripts/changelog.py | .github/scripts/test-changelog.py) select_gate changelog ;;' ;;
    nextest-config)
      replace_line "$file" '    rust-toolchain.toml | .config/nextest.toml | .github/actions/* | .github/workflows/*.yml | .github/workflows/*.yaml) select_invariant_gates ;;' \
        '    rust-toolchain.toml | .github/actions/* | .github/workflows/*.yml | .github/workflows/*.yaml) select_invariant_gates ;;' ;;
    changelog-workflow)
      replace_line "$file" '    rust-toolchain.toml | .config/nextest.toml | .github/actions/* | .github/workflows/*.yml | .github/workflows/*.yaml) select_invariant_gates ;;' \
        '    rust-toolchain.toml | .config/nextest.toml | .github/actions/* | .github/workflows/*.yaml) select_invariant_gates ;;' ;;
    changelog-registry)
      replace_line "$file" $'changelog\tpython3 .github/scripts/changelog.py check\t-\tchangelog.yml\tchangelog\tCheck changelog fragments' \
        $'changelog\tpython3 .github/scripts/changelog.py check\t-\tchangelog.yml\tchangelog\tCheck fragment entries' ;;
    publish-evidence-workflow | publish-evidence-provenance | publish-evidence-sums | publish-evidence-fixture)
      local selection='    .github/workflows/publish.yml | .github/scripts/check-provenance.py | .github/scripts/fixtures/SHA256SUMS | .github/scripts/fixtures/stellar-agent-0.1.0-alpha.12.intoto.jsonl) select_gate self-test:test-publish-release-evidence.py ;;'
      local omitted
      case "$1" in
        publish-evidence-workflow) omitted='.github/workflows/publish.yml | ' ;;
        publish-evidence-provenance) omitted='.github/scripts/check-provenance.py | ' ;;
        publish-evidence-sums) omitted='.github/scripts/fixtures/SHA256SUMS | ' ;;
        publish-evidence-fixture) omitted=' | .github/scripts/fixtures/stellar-agent-0.1.0-alpha.12.intoto.jsonl' ;;
      esac
      replace_line "$file" "$selection" "${selection/"$omitted"/}" ;;
    publish-evidence-jq)
      replace_line "$file" $'self-test:test-publish-release-evidence.py\tpython3 .github/scripts/test-publish-release-evidence.py --mutations\tjq\tci.yml\trelease-contracts\tSelf-test the publish release evidence' \
        $'self-test:test-publish-release-evidence.py\tpython3 .github/scripts/test-publish-release-evidence.py --mutations\t-\tci.yml\trelease-contracts\tSelf-test the publish release evidence' ;;
    rename-source)
      replace_line "$file" '  git diff --name-only -z --no-renames --merge-base "$BASE" -- >"$SCRATCH/diff" ||' \
        '  git diff --name-only -z --merge-base "$BASE" -- >"$SCRATCH/diff" ||' ;;
    untracked-paths)
      replace_line "$file" '  git status --porcelain=v1 -z --untracked-files=all >"$SCRATCH/status" ||' \
        '  git status --porcelain=v1 -z --untracked-files=no >"$SCRATCH/status" ||' ;;
    dev-dependencies)
      replace_line "$file" '    yield manifest.get("dev-dependencies", {})' ;;
    target-dependencies)
      replace_line "$file" '    for platform in manifest.get("target", {}).values():'
      replace_line "$file" '        yield platform.get("dependencies", {})'
      replace_line "$file" '        yield platform.get("dev-dependencies", {})'
      replace_line "$file" '        yield platform.get("build-dependencies", {})' ;;
    unique-gates)
      replace_line "$file" '  SELECTED_POSITIONS=$(printf '"'"'%s'"'"' "$SELECTED" | sort -n | uniq)' \
        '  SELECTED_POSITIONS=$(printf '"'"'%s'"'"' "$SELECTED" | sort -n)' ;;
    failed-gate)
      replace_line "$file" '      failed=$((failed + 1))' '      :' ;;
    unavailable-gate)
      replace_line "$file" '      unavailable=$((unavailable + 1))' '      :' ;;
    fresh-coverage)
      replace_line "$file" '    if [ "$id" = coverage-floors ] && [ "$coverage_written" -eq 0 ]; then' \
        '    if false; then' ;;
  esac
}

# Runs command $2... in a subshell with errexit, logs its output to $1, and
# sets STEP_RC to its status. Callers run it as a plain command, because a
# condition context disables errexit inside the subshell as well.
run_logged() {
  local log=$1
  shift
  set +e
  (
    set -e
    "$@"
  ) >"$log" 2>&1
  STEP_RC=$?
  set -e
}

# Sets CASE_NAME to $1 and runs that case.
run_case() {
  CASE_NAME=$1
  "case_${1//-/_}"
}

# Checks the call log that case $1 left, independently of the case: an
# execution case made only expected calls, and for control $2 fresh-coverage
# the coverage-floors command ran.
check_mutant_calls() {
  local floors
  set_case_paths "$1"
  case "$2" in
    welcome-mutations) set_case_paths welcome-mutations-0 ;;
    welcome-shim) set_case_paths welcome-mutations-1 ;;
  esac
  if [ -d "$STATE" ]; then
    if [ "$2" = feature-discipline-fetch ]; then
      assert_clean_calls "$(argv_record cargo fetch --locked)"
    else
      assert_clean_calls
    fi
  fi
  if [ "$2" = fresh-coverage ]; then
    record_gate_calls
    floors=$(command_record "$(registry_row coverage-floors | cut -f 2)")
    grep -qxF -- "$floors" "$CASE_DIR.calls" || fail "the coverage-floors command was not logged"
  fi
}

# Runs case $1 with a python3 shim that lacks its --mutations status branch.
run_shim_mutant_case() (
  original=$(declare -f write_shim)
  eval "${original/write_shim/write_unmodified_shim}"
  # run_case invokes this override through start_run_case.
  # shellcheck disable=SC2317,SC2329
  write_shim() {
    write_unmodified_shim "$@"
    if [ "$3" = python ]; then
      "$REAL_PYTHON" - "$1" <<'PY'
from pathlib import Path
import sys
path = Path(sys.argv[1])
text = path.read_text()
needle = '''      if [ "${2-}" = --mutations ]; then
        exit "$(status_of "$1 --mutations")"
      fi
'''
assert text.count(needle) == 1, "Python mutation status branch is missing"
path.write_text(text.replace(needle, ""))
PY
    fi
  }
  run_case "$1"
)

# Runs each mutation control $@. The pinning case passes on the clean
# fixture. On a fresh fixture that carries the mutation, it ends with the
# control's assertion message. An execution case also leaves a clean call log.
run_mutations() {
  local control name message log passed=0 total=0 failures="" MUTATION_CASE_ROOT
  mkdir -p "$TMP/cases" "$TMP/logs" "$TMP/xdg"
  build_fixture "$TMP/fixture"
  assert_fixture_complete "$TMP/fixture"
  for control in "$@"; do
    total=$((total + 1))
    read -r name message <<<"$(mutation_case "$control")"
    log="$TMP/logs/$control"
    FIXTURE="$TMP/fixture"
    MUTATION_CASE_ROOT="$TMP/cases/$control/clean"
    mkdir -p "$MUTATION_CASE_ROOT"
    run_logged "$log.clean.log" run_case "$name"
    if [ "$STEP_RC" -ne 0 ]; then
      failures="$failures $control"
      continue
    fi
    MUTATION_CASE_ROOT="$TMP/cases/$control/mutant"
    mkdir -p "$MUTATION_CASE_ROOT"
    FIXTURE="$TMP/mutant-$control"
    run_logged "$log.fixture.log" build_fixture "$FIXTURE" "$control"
    if [ "$STEP_RC" -ne 0 ]; then
      failures="$failures $control"
      continue
    fi
    if [ "$control" = welcome-shim ]; then
      run_logged "$log.mutant.log" run_shim_mutant_case "$name"
    else
      run_logged "$log.mutant.log" run_case "$name"
    fi
    if [ "$STEP_RC" -eq 0 ] || [ "$(tail -n 1 "$log.mutant.log")" != "$message" ]; then
      echo "the mutant run did not end with '$message'" >>"$log.mutant.log"
      failures="$failures $control"
      continue
    fi
    run_logged "$log.calls.log" check_mutant_calls "$name" "$control"
    if [ "$STEP_RC" -ne 0 ]; then
      failures="$failures $control"
      continue
    fi
    cp "$TMP/fixture/$SCRIPT_REL" "$FIXTURE/$SCRIPT_REL"
    if [ "$control" = archive-list-status ]; then
      cp "$TMP/fixture/.github/scripts/package-skill.sh" "$FIXTURE/.github/scripts/package-skill.sh"
      "$REAL_PYTHON" -c 'import hashlib, pathlib, sys; assert hashlib.md5(pathlib.Path(sys.argv[1]).read_bytes()).digest() == hashlib.md5(pathlib.Path(sys.argv[2]).read_bytes()).digest()' \
        "$TMP/fixture/.github/scripts/package-skill.sh" "$FIXTURE/.github/scripts/package-skill.sh"
    fi
    "$REAL_PYTHON" -c 'import hashlib, pathlib, sys; assert hashlib.md5(pathlib.Path(sys.argv[1]).read_bytes()).digest() == hashlib.md5(pathlib.Path(sys.argv[2]).read_bytes()).digest()' \
      "$TMP/fixture/$SCRIPT_REL" "$FIXTURE/$SCRIPT_REL"
    # Each selector case compares with main; restoring bytes must also restore
    # the fixture baseline so the probe does not select the script itself.
    (cd "$FIXTURE" && git add -A && git commit -q --allow-empty -m "restore mutation")
    MUTATION_CASE_ROOT="$TMP/cases/$control/restored"
    mkdir -p "$MUTATION_CASE_ROOT"
    run_logged "$log.restored.log" run_case "$name"
    if [ "$STEP_RC" -ne 0 ]; then
      failures="$failures $control"
      continue
    fi
    passed=$((passed + 1))
  done
  for control in $failures; do
    echo "FAILED $control"
    for log in "$TMP/logs/$control".{clean,fixture,mutant,calls,restored}.log; do
      if [ -f "$log" ]; then
        sed 's/^/  /' "$log"
      fi
    done
  done
  echo "preflight mutation controls: $passed of $total passed"
  [ -z "$failures" ] || exit 1
}

usage() {
  echo "usage: test-preflight.sh [--case <name> | --mutations [<control>]]" >&2
  exit 2
}

main() {
  local selected=$CASES name passed=0 total=0 failures="" rc
  if [ "${1:-}" = --mutations ]; then
    if [ "$#" -eq 1 ]; then
      # shellcheck disable=SC2086
      run_mutations $MUTATION_CONTROLS
    elif [ "$#" -eq 2 ] && mutation_case "$2" >/dev/null; then
      case "$2" in
        welcome-mutations) run_mutations welcome-mutations welcome-shim ;;
        *) run_mutations "$2" ;;
      esac
    else
      usage
    fi
    DONE=1
    exit 0
  fi
  if [ "$#" -gt 0 ]; then
    if [ "$#" -ne 2 ] || [ "$1" != --case ]; then
      usage
    fi
    case " $(printf '%s' "$CASES" | tr '\n' ' ') " in
      *" $2 "*) selected=$2 ;;
      *) usage ;;
    esac
  fi
  mkdir -p "$TMP/cases" "$TMP/logs" "$TMP/xdg"
  build_fixture "$FIXTURE"
  if ! assert_fixture_complete "$FIXTURE"; then
    exit 1
  fi
  for name in $selected; do
    total=$((total + 1))
    set +e
    (
      set -e
      CASE_NAME=$name
      "case_${name//-/_}"
    ) >"$TMP/logs/$name.log" 2>&1
    rc=$?
    set -e
    if [ "$rc" -eq 0 ]; then
      passed=$((passed + 1))
    else
      failures="$failures $name"
    fi
  done
  for name in $failures; do
    echo "FAILED $name"
    sed 's/^/  /' "$TMP/logs/$name.log"
  done
  echo "preflight test: $passed of $total passed"
  if [ -n "$failures" ]; then
    exit 1
  fi
}

main "$@"
DONE=1
