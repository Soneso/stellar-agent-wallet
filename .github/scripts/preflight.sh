#!/usr/bin/env bash
# Runs the local CI gates that apply to the files a branch changes, then
# prints one table row per gate for the pull request description.
#
# Usage: preflight.sh [--base <ref>] [--full | --quick] [--no-suites] [--list]
#
#   --base <ref>  Compares the branch with its merge base with <ref>. The
#                 default is upstream/next, or origin/next when upstream/next
#                 is missing or an ancestor of origin/next, or next when
#                 neither exists.
#   --full        Selects every gate, with workspace Cargo commands. The
#                 doctest rows need --no-suites.
#   --quick       Selects ten checks with workspace commands, without a diff
#                 or merge base. Cannot combine with --full or --base.
#   --no-suites   Selects doctest and feature-on:doctest in place of test
#                 and feature-on:test, and neither when no selected package
#                 has a library target. Never selects test-support-friendbot
#                 or the coverage and floor rows. Combines with every other
#                 option.
#   --list        Prints the selected gates as <id><TAB><command>, one per
#                 line in registry order, and runs nothing.
#
# Outside --quick, the changed set unites paths that differ from the merge base
# and the paths git status lists, untracked files included. Deleted paths stay
# in the set and select gates, including scope self-tests and shellcheck-preflight.
# Only shellcheck-changed operands and self-tests selected by their own changed
# path require that file to exist. Each path selects every scope it matches:
#
#   workflows  .github/workflows/*.yml or *.yaml, .github/actions/, .github/labels.yml
#   scripts    .github/scripts/
#   surface    each path that is_scanned of check-install-surface.py accepts:
#              the Markdown files and manifests that check reads
#   skill      skills/, .claude-plugin/
#   inbox-js   crates/stellar-agent-approval-ui/src/web/,
#              crates/stellar-agent-approval-ui/src/operator_enroll/web/,
#              crates/stellar-agent-approval-remote/src/web/ and
#              crates/stellar-agent-webauthn-bridge/src/web/
#   rust       crates/, tests/, examples/, and the root files Cargo.toml,
#              Cargo.lock, rust-toolchain.toml, rustfmt.toml, Cross.toml, and
#              deny.toml; it selects machete, as CI does for Rust inputs
#
# Outside --quick, a docs path outside the surface scope adds no gates beyond
# the four always gates. Directory scopes also apply to Markdown files. A path under interop/
# adds no gate of its own; the interop harnesses run under --full.
# select_for_path holds the triggers, and plan_surface_self_test the trigger
# of the surface scope. Every trigger of workflow-invariants also selects the
# self-test of check-workflow-invariants.py, through select_invariant_gates.
# A gate that several triggers select runs once, at its registry position.
#
# Clippy, rustdoc, and tests select the owning packages and their direct
# dependents when every changed Rust path belongs to a workspace member.
# Normal, dev, and build dependencies, including target tables, count.
# --full and --quick keep workspace commands instead of narrowing packages.
# Unowned paths, including root manifests, the lockfile, the toolchain, and
# deleted members, select workspace commands. Tests use the declared subset
# of the offline features; clippy and rustdoc use every declared feature
# except mainnet-write. Feature-on rows add mainnet-write only when a
# selected package declares it. Off rows pass --no-default-features;
# feature-on rows keep the default features. Doctest rows list only the
# selected packages with a library target, a [lib] table or a src/lib.rs
# without autolib = false, and take their features from those packages alone;
# a selection without such a package selects no doctest row.
#
# A selected gate whose tool or Python module is missing is unavailable: its
# row names the requirement and an install hint, and the later gates still
# run. A failing gate does not stop the later gates either.
#
# Exit codes: 0 when every selected gate ran and passed, and 1 when a gate
# failed or was unavailable. Exit code 2 means a usage error, a missing
# prerequisite, a base without a merge base, an unreadable workspace
# manifest, or, without --full or --quick, a check-install-surface.py that Python cannot
# load.
#
# Needs bash 3.2 or later, git, python3 3.11 or later (for tomllib), awk,
# grep, sed, sort, uniq, and mktemp. The Python blocks use the standard
# library only. The script keeps its temporary files under ${TMPDIR:-/tmp} and
# removes them on exit.
set -euo pipefail

# The test features of the CI test and coverage jobs.
OFFLINE_FEATURES=test-helpers,test-hooks,test-loopback,verifier-registry
# The crate whose vendored sources select the tree check and package planner.
VENDORED_CRATE=stellar-agent-smart-account
# The crate whose Friendbot unit tests build with testnet-helpers alone.
# Its library tests run whenever the test packages include it.
TEST_SUPPORT_CRATE=stellar-agent-test-support
# The workflows whose referenced scripts the structural invariants check reads.
INVARIANT_WORKFLOWS="release publish notarize-smoke labels stale triage triage-review triage-sweep welcome coverage release-rehearsal ci vendored-wasm testnet install-surface take changelog"

die() {
  echo "preflight: $*" >&2
  exit 2
}

usage() {
  echo "usage: preflight.sh [--base <ref>] [--full | --quick] [--no-suites] [--list] (--quick excludes --base)" >&2
  exit 2
}

# Prints the gate registry, one record per line with six tab-separated
# fields: id, command, requirements, and the workflow, job, and step name of
# the CI step the gate mirrors. Requirements are comma-separated and checked
# in order. A "-" requirement means none, and a "-" CI step means the gate
# mirrors none. test-preflight.sh checks every named step against the
# workflows. The line order is the order of --list, of the run, and of the
# table.
registry_records() {
  local FEATURES_EXCEPT_MAINNET_WRITE quoted_base
  # The resolved base enters a command that execute_gate evals, so it is
  # shell-quoted: a revision with spaces or braces stays one argument.
  printf -v quoted_base '%q' "${BASE-}"
  FEATURES_EXCEPT_MAINNET_WRITE=$(python3 - <<'PYFEATURES'
import glob
import pathlib
import tomllib
import sys
# bash reads this output, and Python on Windows prints CRLF by default.
sys.stdout.reconfigure(newline="\n")
root = tomllib.loads(pathlib.Path("Cargo.toml").read_text(encoding="utf-8"))
features = set()
for pattern in root["workspace"]["members"]:
    for member in glob.glob(pattern):
        path = pathlib.Path(member) / "Cargo.toml"
        if path.exists():
            try:
                features.update(tomllib.loads(path.read_text(encoding="utf-8")).get("features", {}))
            except (OSError, ValueError) as error:
                print(f"preflight: cannot read {path}: {error}", file=sys.stderr)
                raise SystemExit(2)
print(",".join(sorted(features - {"default", "mainnet-write"})))
PYFEATURES
  )
  cat <<EOF
docs-style	python3 .github/scripts/check-docs-style.py	-	install-surface.yml	install-surface	Check the docs style
install-surface	python3 .github/scripts/check-install-surface.py	-	install-surface.yml	install-surface	Check the install surface
gate-tool-versions	bash .github/scripts/check-gate-tool-versions.sh	-	install-surface.yml	install-surface	Check the gate tool versions
docs-reads	python3 .github/scripts/check-docs-reads.py	-	ci.yml	release-contracts	Check the documentation reads
changelog	python3 .github/scripts/changelog.py check	-	changelog.yml	changelog	Check changelog fragments
self-test:test-changelog.py	python3 .github/scripts/test-changelog.py	-	changelog.yml	changelog	Test changelog fragments
actionlint	actionlint	actionlint	install-surface.yml	install-surface	Check workflows
feature-discipline	python3 .github/scripts/check-feature-discipline.py	cargo,yaml	ci.yml	feature-discipline	Check feature discipline and assertions
self-test:test-check-feature-discipline.py	python3 .github/scripts/test-check-feature-discipline.py --mutations	cargo,yaml	ci.yml	feature-discipline	Self-test feature discipline and assertions
self-test:test-check-binary-marker.sh	bash .github/scripts/test-check-binary-marker.sh	-	ci.yml	feature-discipline	Self-test feature discipline and assertions
self-test:test-release-checks.sh	bash .github/scripts/test-release-checks.sh	-	ci.yml	feature-discipline	Self-test feature discipline and assertions
self-test:test-check-provenance.py	python3 .github/scripts/test-check-provenance.py --mutations	-	ci.yml	feature-discipline	Self-test feature discipline and assertions
consolidation	python3 .github/scripts/check-consolidation.py base $quoted_base	-	ci.yml	feature-discipline	Check the consolidation inventory
self-test:test-check-consolidation.py	python3 .github/scripts/test-check-consolidation.py --mutations	-	ci.yml	feature-discipline	Self-test feature discipline and assertions
serial-order	python3 .github/scripts/check-serial-order.py	-	ci.yml	feature-discipline	Check serial key order
self-test:test-check-serial-order.py	python3 .github/scripts/test-check-serial-order.py	-	ci.yml	feature-discipline	Self-test feature discipline and assertions
self-test:test-check-serial-order.py-mutations	python3 .github/scripts/test-check-serial-order.py --mutations	-	ci.yml	feature-discipline	Self-test feature discipline and assertions
workflow-invariants	python3 .github/scripts/check-workflow-invariants.py	yaml	ci.yml	release-contracts	Check the workflow structure and the label sync
self-test:test-check-coverage.py	python3 .github/scripts/test-check-coverage.py	-	ci.yml	release-contracts	Self-test the coverage floor gate
self-test:test-check-crates-exist.sh	bash .github/scripts/test-check-crates-exist.sh	jq	ci.yml	release-contracts	Self-test the crates.io existence check
self-test:test-install-packages.py	python3 .github/scripts/test-install-packages.py	-	ci.yml	release-contracts	Self-test the package installation
self-test:test-check-production-surface.py	python3 .github/scripts/test-check-production-surface.py	-	ci.yml	release-contracts	Self-test the production surface check
self-test:test-check-test-results.py	python3 .github/scripts/test-check-test-results.py	-	ci.yml	release-contracts	Self-test the test result check
self-test:test-check-test-results.py-mutations	python3 .github/scripts/test-check-test-results.py --mutations	-	ci.yml	release-contracts	Self-test the test result check
self-test:test-check-docs-reads.py	python3 .github/scripts/test-check-docs-reads.py	-	ci.yml	release-contracts	Self-test the documentation read check
self-test:test-maintenance-docs.py	python3 .github/scripts/test-maintenance-docs.py	-	ci.yml	release-contracts	Self-test maintenance documentation
self-test:test-check-docs-style.py	python3 .github/scripts/test-check-docs-style.py	-	install-surface.yml	install-surface	Self-test Python checks on Python 3.13
self-test:test-check-docs-style.py-mutations	python3 .github/scripts/test-check-docs-style.py --mutations	-	install-surface.yml	install-surface	Self-test Python checks on Python 3.13
self-test:test-check-gate-tool-versions.sh	bash .github/scripts/test-check-gate-tool-versions.sh	-	install-surface.yml	install-surface	Self-test the gate tool version check
self-test:test-check-install-surface.py	python3 .github/scripts/test-check-install-surface.py	-	install-surface.yml	install-surface	Self-test Python checks on Python 3.13
self-test:test-check-install-surface.py-mutations	python3 .github/scripts/test-check-install-surface.py --mutations	-	install-surface.yml	install-surface	Self-test Python checks on Python 3.13
self-test:test-check-no-direct-sasignersetbaselined-emit.sh	bash .github/scripts/test-check-no-direct-sasignersetbaselined-emit.sh	-	ci.yml	release-contracts	Self-test the signer-set baseline gate
self-test:test-check-proof-matrix.py	python3 .github/scripts/test-check-proof-matrix.py	-	ci.yml	release-contracts	Self-test the proof matrix check
self-test:test-check-ref-on-main.sh	bash .github/scripts/test-check-ref-on-main.sh	-	ci.yml	release-contracts	Self-test the ref-on-main check
self-test:test-check-run-evidence.py	python3 .github/scripts/test-check-run-evidence.py --mutations	-	ci.yml	release-contracts	Self-test the run evidence check
self-test:test-check-workflow-invariants.py	python3 .github/scripts/test-check-workflow-invariants.py	yaml	ci.yml	workflow-selftests	Self-test the workflow structure and the label sync
self-test:test-classify-docs-only.py	python3 .github/scripts/test-classify-docs-only.py	-	ci.yml	release-contracts	Self-test the docs-only classifier
self-test:test-classify-self-tests.py	python3 .github/scripts/test-classify-self-tests.py	-	ci.yml	release-contracts	Self-test the self-test classifier
self-test:test-ci-result.py	python3 .github/scripts/test-ci-result.py	-	ci.yml	release-contracts	Self-test the CI result gate
self-test:test-ci-result.py-mutations	python3 .github/scripts/test-ci-result.py --mutations	-	ci.yml	release-contracts	Self-test the CI result gate
self-test:test-compare-crate-sums.py	python3 .github/scripts/test-compare-crate-sums.py	-	ci.yml	release-contracts	Self-test the crate checksum comparison
self-test:test-preflight.sh	bash .github/scripts/test-preflight.sh && bash .github/scripts/test-preflight.sh --mutations	-	install-surface.yml	install-surface	Self-test the preflight
self-test:test-release-notes.sh	bash .github/scripts/test-release-notes.sh	-	ci.yml	release-contracts	Self-test release notes
self-test:test-publish-crates-check.sh	.github/scripts/test-publish-crates-check.sh	cargo	ci.yml	release-contracts	Self-test the publish tier check
self-test:test-publish-crates-verify.sh	bash .github/scripts/test-publish-crates-verify.sh	cargo	ci.yml	release-contracts	Self-test the publish verification
self-test:test-publish-release-evidence.py	python3 .github/scripts/test-publish-release-evidence.py --mutations	jq	ci.yml	release-contracts	Self-test the publish release evidence
self-test:test-rebuild-vendored-wasm.sh	bash .github/scripts/test-rebuild-vendored-wasm.sh	shasum	vendored-wasm.yml	check	Self-test (bash 5, GNU tools)
self-test:test-rebuild-vendored-wasm.sh-mutations	bash .github/scripts/test-rebuild-vendored-wasm.sh --mutations	shasum	vendored-wasm.yml	check	Mutation controls
self-test:test-run-testnet-acceptance.sh	bash .github/scripts/test-run-testnet-acceptance.sh	-	ci.yml	release-contracts	Self-test the testnet acceptance driver
self-test:test-sync-labels.py	python3 .github/scripts/test-sync-labels.py	yaml	ci.yml	workflow-selftests	Self-test the workflow structure and the label sync
self-test:test-shell-exit-sentinels.py	python3 .github/scripts/test-shell-exit-sentinels.py	-	ci.yml	release-contracts	Self-test shell exit sentinels
self-test:test-take-workflow.py	python3 .github/scripts/test-take-workflow.py	yaml,jq	ci.yml	workflow-selftests	Self-test the workflow structure and the label sync
self-test:test-take-workflow.py-mutations	python3 .github/scripts/test-take-workflow.py --mutations	yaml,jq	ci.yml	workflow-selftests	Self-test the workflow structure and the label sync
self-test:test-triage-workflow.py	python3 .github/scripts/test-triage-workflow.py	yaml,jq	ci.yml	workflow-selftests	Self-test the workflow structure and the label sync
self-test:test-validate-unsigned-archive.py	python3 .github/scripts/test-validate-unsigned-archive.py	-	ci.yml	release-contracts	Self-test the unsigned archive validation
self-test:test-welcome-workflow.py	python3 .github/scripts/test-welcome-workflow.py	jq	ci.yml	workflow-selftests	Self-test the workflow structure and the label sync
self-test:test-welcome-workflow.py-mutations	python3 .github/scripts/test-welcome-workflow.py --mutations	jq	ci.yml	workflow-selftests	Self-test the workflow structure and the label sync
shellcheck-release-notes	shellcheck -s bash .github/scripts/release/notes.sh .github/scripts/test-release-notes.sh	shellcheck	ci.yml	release-contracts	Shellcheck release notes scripts
shellcheck-preflight	shellcheck -s bash .github/scripts/preflight.sh .github/scripts/test-preflight.sh	shellcheck	install-surface.yml	install-surface	Shellcheck the preflight
shellcheck-changed	shellcheck -s bash	shellcheck	-	-	-
deploy-shellcheck	shellcheck -s bash scripts/deploy/bootstrap.sh scripts/deploy/mcp-launch scripts/deploy/cli-launch scripts/deploy/provision scripts/deploy/validate-macos.sh scripts/deploy/validate-linux.sh scripts/deploy/test-deploy.sh scripts/deploy/acl-check.sh scripts/deploy/validation-common.sh	shellcheck	ci.yml	deploy-scripts	Shellcheck the deployment scripts
deploy-harness	bash scripts/deploy/test-deploy.sh	perl	ci.yml	deploy-scripts	Run the deployment harness
skill-source	bash .github/scripts/package-skill.sh --check-source	-	-	-	-
package-skill	.github/scripts/package-skill.sh --check	zip,unzip,zipinfo,shasum	ci.yml	release-contracts	Check the skill archive
vendored-tree-check	bash .github/scripts/rebuild-vendored-wasm.sh --check-tree --repo-root .	shasum	vendored-wasm.yml	check	Tree check
publish-check	.github/scripts/publish-crates.sh --check	cargo	ci.yml	release-contracts	Check the publish tiers
baseline-gate	bash .github/scripts/check-no-direct-sasignersetbaselined-emit.sh	-	ci.yml	release-contracts	Check the signer-set baseline gate
fmt	cargo fmt --all -- --check	cargo	ci.yml	fmt	Check formatting
clippy	cargo clippy --workspace --all-targets --no-default-features --features $FEATURES_EXCEPT_MAINNET_WRITE -- -D warnings	cargo	ci.yml	clippy	Run clippy
rustdoc	RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps --no-default-features --features $FEATURES_EXCEPT_MAINNET_WRITE	cargo	ci.yml	doc	Build the rustdoc
test	cargo test --workspace --no-default-features --features $OFFLINE_FEATURES	cargo	ci.yml	test	Run the shard tests
doctest	cargo test --workspace --no-default-features --features $OFFLINE_FEATURES --doc	cargo	ci.yml	test-extra	Run the offline doctests
proof-matrix	python3 .github/scripts/check-proof-matrix.py --configuration feature-off --workspace	cargo	ci.yml	test-extra	Check the proof matrix
feature-on:clippy	cargo clippy --workspace --all-targets --features mainnet-write,$FEATURES_EXCEPT_MAINNET_WRITE -- -D warnings	cargo	ci.yml	feature-on-clippy	Run clippy
feature-on:doc	RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps --features mainnet-write,$FEATURES_EXCEPT_MAINNET_WRITE	cargo	ci.yml	feature-on-doc	Build the rustdoc
feature-on:test	cargo test --workspace --features mainnet-write,$OFFLINE_FEATURES	cargo	ci.yml	feature-on-test	Run the shard tests
feature-on:doctest	cargo test --workspace --features mainnet-write,$OFFLINE_FEATURES --doc	cargo	ci.yml	feature-on-test-extra	Run the feature-on doctests
feature-on:network	cargo check -p stellar-agent-network --features mainnet-write	cargo	ci.yml	feature-on-test-extra	Check network feature forwarding in isolation
proof-matrix:feature-on	python3 .github/scripts/check-proof-matrix.py --configuration feature-on --workspace	cargo	ci.yml	feature-on-test-extra	Check the proof matrix
release-shape	bash .github/scripts/release/check-host.sh	cargo,libudev	ci.yml	release-shape	Build and check the release binaries
test-support-friendbot	cargo test -p $TEST_SUPPORT_CRATE --no-default-features --features testnet-helpers --lib	cargo	ci.yml	test-extra	Run the test-support Friendbot unit tests
production-surface	python3 .github/scripts/check-production-surface.py	cargo,libudev	ci.yml	test-extra	Check the production test-helper boundary
machete	cargo machete	cargo,cargo-machete	ci.yml	machete	Check for unused dependencies
deny	cargo deny check	cargo,cargo-deny	ci.yml	deny	Check licenses and advisories
coverage	cargo llvm-cov nextest --profile ci --workspace --no-default-features --features $OFFLINE_FEATURES --json --summary-only --output-path cov-feature-off.json	cargo,cargo-llvm-cov,cargo-nextest	coverage.yml	coverage-off	Measure offline line coverage
coverage-floors	python3 .github/scripts/check-coverage.py cov-feature-off.json --configuration feature-off	-	coverage.yml	coverage	Enforce per-crate line-coverage floors
coverage:feature-on	cargo llvm-cov nextest --profile ci --workspace --features mainnet-write,$OFFLINE_FEATURES --json --summary-only --output-path cov-feature-on.json	cargo,cargo-llvm-cov,cargo-nextest	coverage.yml	coverage-on	Measure feature-on offline line coverage
coverage-floors:feature-on	python3 .github/scripts/check-coverage.py cov-feature-on.json --configuration feature-on	-	coverage.yml	coverage	Enforce feature-on line-coverage floors
inbox-js	node --test crates/stellar-agent-approval-ui/src/web/app_shared.test.mjs crates/stellar-agent-webauthn-bridge/src/web/glue.test.mjs crates/stellar-agent-approval-remote/src/web/signed-login.test.mjs	node	ci.yml	inbox-js	Test the inbox renderers
mainnet-presence-js	node --test crates/stellar-agent-approval-ui/src/web/presence.test.mjs	node	ci.yml	inbox-js	Test the mainnet approval pages
interop:mpp	.github/scripts/test-mpp-interop.sh	node,corepack	ci.yml	mpp-interop	Run the MPP interop harness
interop:sdk-v17	.github/scripts/test-sdk-v17-interop.sh	node,corepack	ci.yml	sdk-v17-interop	Run the stellar-sdk v17 interop harness
EOF
}

# Loads the id, command, and requirements of each registry record into
# REG_ID, REG_CMD, and REG_REQ. A per-package run replaces the workspace
# clippy, rustdoc, test, and doctest commands. The planner appends the operands of
# the shellcheck-changed command.
load_registry() {
  local id command requirements records
  records=$(registry_records) || die "cannot read workspace manifests"
  REG_COUNT=0
  while IFS=$'\t' read -r id command requirements _; do
    REG_ID[REG_COUNT]=$id
    REG_CMD[REG_COUNT]=$command
    REG_REQ[REG_COUNT]=$requirements
    REG_COUNT=$((REG_COUNT + 1))
  done <<<"$records"
}

# Sets GATE to the registry position of gate id $1, or to -1.
find_gate() {
  local position=0
  GATE=-1
  while [ "$position" -lt "$REG_COUNT" ]; do
    if [ "${REG_ID[position]}" = "$1" ]; then
      GATE=$position
      return 0
    fi
    position=$((position + 1))
  done
}

# Selects the gate at registry position $1. plan() orders the selection and
# keeps each position once.
select_position() {
  SELECTED="$SELECTED$1"$'\n'
}

# Selects gate id $1. Every trigger names a registered id.
select_gate() {
  find_gate "$1"
  if [ "$GATE" -lt 0 ]; then
    die "no gate named $1"
  fi
  select_position "$GATE"
}

check_prerequisites() {
  local tool
  if [ "${BASH_VERSINFO[0]}" -lt 3 ] ||
    { [ "${BASH_VERSINFO[0]}" -eq 3 ] && [ "${BASH_VERSINFO[1]}" -lt 2 ]; }; then
    die "bash 3.2 or later is required"
  fi
  for tool in git python3 awk grep sed sort uniq mktemp; do
    command -v "$tool" >/dev/null 2>&1 || die "$tool is required"
  done
  python3 -c 'import sys; raise SystemExit(0 if sys.version_info >= (3, 11) else 1)' ||
    die "python3 3.11 or later is required"
}

# Sets BASE to the ref that the branch is diffed against, and exits 2 unless
# BASE names a commit that shares a merge base with HEAD.
resolve_base() {
  local fetch_remote=origin requested_base=$BASE
  if [ -z "$BASE" ]; then
    BASE=next
    if git rev-parse --verify --quiet 'origin/next^{commit}' >/dev/null; then
      BASE=origin/next
    fi
    # origin/next stays the base when it contains upstream/next, which holds
    # after a fork sync that did not fetch upstream.
    if git rev-parse --verify --quiet 'upstream/next^{commit}' >/dev/null &&
      ! { [ "$BASE" = origin/next ] &&
        git merge-base --is-ancestor upstream/next origin/next; }; then
      BASE=upstream/next
    fi
  fi
  if ! git rev-parse --verify --quiet "$BASE^{commit}" >/dev/null ||
    ! git merge-base HEAD "$BASE" >/dev/null 2>&1; then
    if [ "$BASE" = upstream/next ] ||
      { [ -z "$requested_base" ] && [ "$BASE" = next ] &&
        git remote get-url upstream >/dev/null 2>&1; }; then
      fetch_remote=upstream
    fi
    die "cannot find a merge base with $BASE; run git fetch $fetch_remote next or pass --base <ref>"
  fi
}

# Writes the changed set to $SCRATCH/changed: the union of the paths that
# differ from the merge base with $BASE and the paths of git status, sorted by
# bytes, each followed by NUL.
collect_changed_set() {
  git diff --name-only -z --no-renames --merge-base "$BASE" -- >"$SCRATCH/diff" ||
    die "cannot compare the branch with its merge base with $BASE"
  git status --porcelain=v1 -z --untracked-files=all >"$SCRATCH/status" ||
    die "git status failed"
  python3 - "$SCRATCH/diff" "$SCRATCH/status" >"$SCRATCH/changed" <<'PY'
import sys

with open(sys.argv[1], "rb") as stream:
    paths = [path for path in stream.read().split(b"\0") if path]
with open(sys.argv[2], "rb") as stream:
    records = iter(stream.read().split(b"\0"))
for record in records:
    if not record:
        continue
    # A record is "XY <path>". A rename or copy record carries its source
    # path as the next field.
    status, path = record[:2], record[3:]
    paths.append(path)
    if b"R" in status or b"C" in status:
        paths.append(next(records))
out = sys.stdout.buffer
for path in sorted(set(paths)):
    out.write(path + b"\0")
PY
}

# Prints the .github/scripts/ paths that the invariants workflows and the
# files under .github/actions/ name, in subdirectories too, one per line,
# sorted.
invariant_script_paths() {
  local name inputs=()
  for name in $INVARIANT_WORKFLOWS; do
    if [ -f ".github/workflows/$name.yml" ]; then
      inputs+=(".github/workflows/$name.yml")
    fi
  done
  if [ -d .github/actions ]; then
    inputs+=(.github/actions)
  fi
  if [ "${#inputs[@]}" -eq 0 ]; then
    return 0
  fi
  { grep -rhoE '\.github/scripts/[A-Za-z0-9_.-]+(/[A-Za-z0-9_.-]+)*' "${inputs[@]}" || true; } | sort -u
}

# Succeeds when path $1 is one of INVARIANT_SCRIPTS.
is_invariant_script() {
  case $'\n'"$INVARIANT_SCRIPTS"$'\n' in
    *$'\n'"$1"$'\n'*) return 0 ;;
  esac
  return 1
}

# Selects the self-test records that a change to path $1 triggers: the
# self-test of each checked file, and the record of a changed self-test file
# that still exists.
select_self_tests() {
  case "$1" in
    README.md | docs/maintainers/building.md | docs/mcp.md | skills/stellar-agent-wallet/references/troubleshooting.md | skills/stellar-agent-wallet/references/mcp-tools.md | crates/stellar-agent-mcp/src/tools/transaction_status.rs | crates/stellar-agent-approval-remote/Cargo.toml)
      select_gate self-test:test-maintenance-docs.py ;;
  esac
  case "$1" in
    .github/scripts/package-skill.sh | .github/scripts/check-packaged-markers.sh | .github/scripts/rebuild-vendored-wasm.sh | .github/scripts/check-no-direct-sasignersetbaselined-emit.sh | .github/scripts/preflight.sh | .github/scripts/release/verify-archive.sh | .github/scripts/release/verify-install.sh)
      select_gate self-test:test-shell-exit-sentinels.py ;;
    .github/scripts/test-check-binary-marker.sh | .github/scripts/test-shell-exit-sentinels.py)
      if [ -f "$1" ]; then
        select_gate self-test:test-shell-exit-sentinels.py
      fi ;;
  esac
  case "$1" in
    changelog.d/* | .github/scripts/changelog.py) select_gate self-test:test-changelog.py ;;
    .github/scripts/check-coverage.py) select_gate self-test:test-check-coverage.py ;;
    .github/scripts/check-crates-exist.sh) select_gate self-test:test-check-crates-exist.sh ;;
    .github/scripts/install-packages.sh) select_gate self-test:test-install-packages.py ;;
    .github/scripts/check-production-surface.py) select_gate self-test:test-check-production-surface.py ;;
    .github/scripts/check-test-results.py)
      select_gate self-test:test-check-test-results.py
      select_gate self-test:test-check-test-results.py-mutations
      ;;
    .github/scripts/check-docs-reads.py) select_gate self-test:test-check-docs-reads.py ;;
    .github/scripts/check-docs-style.py)
      select_gate self-test:test-check-docs-style.py
      select_gate self-test:test-check-docs-style.py-mutations
      ;;
    .github/scripts/check-gate-tool-versions.sh) select_gate self-test:test-check-gate-tool-versions.sh ;;
    .github/scripts/check-install-surface.py)
      select_gate self-test:test-check-install-surface.py
      select_gate self-test:test-check-install-surface.py-mutations
      ;;
    .github/scripts/check-no-direct-sasignersetbaselined-emit.sh)
      select_gate self-test:test-check-no-direct-sasignersetbaselined-emit.sh
      ;;
    .github/scripts/check-proof-matrix.py) select_gate self-test:test-check-proof-matrix.py ;;
    .github/scripts/check-ref-on-main.sh) select_gate self-test:test-check-ref-on-main.sh ;;
    .github/scripts/check-run-evidence.py) select_gate self-test:test-check-run-evidence.py ;;
    .github/scripts/classify-docs-only.py) select_gate self-test:test-classify-docs-only.py ;;
    .github/scripts/classify-self-tests.py) select_gate self-test:test-classify-self-tests.py ;;
    .github/scripts/changed_paths.py)
      select_gate self-test:test-classify-docs-only.py
      select_gate self-test:test-classify-self-tests.py ;;
    .github/scripts/ci-result.py)
      select_gate self-test:test-ci-result.py
      select_gate self-test:test-ci-result.py-mutations
      ;;
    .github/scripts/docs_paths.py)
      select_gate self-test:test-classify-docs-only.py
      select_gate self-test:test-check-docs-reads.py ;;
    .github/scripts/check-workflow-invariants.py) select_gate self-test:test-check-workflow-invariants.py ;;
    .github/scripts/compare-crate-sums.py) select_gate self-test:test-compare-crate-sums.py ;;
    .github/scripts/preflight.sh | .github/scripts/package-skill.sh) select_gate self-test:test-preflight.sh ;;
    .github/scripts/release/notes.sh) select_gate self-test:test-release-notes.sh ;;
    .github/scripts/publish-crates.sh)
      select_gate self-test:test-publish-crates-check.sh
      select_gate self-test:test-publish-crates-verify.sh
      ;;
    .github/scripts/rebuild-vendored-wasm.sh)
      select_gate self-test:test-rebuild-vendored-wasm.sh
      select_gate self-test:test-rebuild-vendored-wasm.sh-mutations ;;
    .github/scripts/test-rebuild-vendored-wasm.sh)
      if [ -f "$1" ]; then
        select_gate self-test:test-rebuild-vendored-wasm.sh
        select_gate self-test:test-rebuild-vendored-wasm.sh-mutations
        select_gate self-test:test-shell-exit-sentinels.py
      fi
      ;;
    .github/scripts/run-testnet-acceptance.sh | .github/scripts/check-payment-evidence.py) select_gate self-test:test-run-testnet-acceptance.sh ;;
    .github/scripts/sync-labels.py | .github/labels.yml | .github/workflows/labels.yml)
      select_gate self-test:test-sync-labels.py
      ;;
    .github/workflows/take.yml)
      select_gate self-test:test-take-workflow.py
      select_gate self-test:test-take-workflow.py-mutations ;;
    .github/scripts/test-take-workflow.py)
      if [ -f "$1" ]; then
        select_gate self-test:test-take-workflow.py
        select_gate self-test:test-take-workflow.py-mutations
      fi ;;
    .github/workflows/triage.yml) select_gate self-test:test-triage-workflow.py ;;
    .github/workflows/triage-review.yml) select_gate self-test:test-triage-workflow.py ;;
    .github/workflows/triage-sweep.yml) select_gate self-test:test-triage-workflow.py ;;
    .github/scripts/validate-unsigned-archive.py) select_gate self-test:test-validate-unsigned-archive.py ;;
    .github/workflows/welcome.yml)
      select_gate self-test:test-welcome-workflow.py
      select_gate self-test:test-welcome-workflow.py-mutations ;;
    .github/scripts/test-welcome-workflow.py)
      if [ -f "$1" ]; then
        select_gate self-test:test-welcome-workflow.py
        select_gate self-test:test-welcome-workflow.py-mutations
      fi
      ;;
    .github/scripts/test-check-docs-style.py)
      if [ -f "$1" ]; then
        select_gate self-test:test-check-docs-style.py
        select_gate self-test:test-check-docs-style.py-mutations
      fi
      ;;
    .github/scripts/test-check-test-results.py)
      if [ -f "$1" ]; then
        select_gate self-test:test-check-test-results.py
        select_gate self-test:test-check-test-results.py-mutations
      fi
      ;;
    .github/scripts/test-check-install-surface.py)
      if [ -f "$1" ]; then
        select_gate self-test:test-check-install-surface.py
        select_gate self-test:test-check-install-surface.py-mutations
      fi
      ;;
    .github/scripts/test-ci-result.py)
      if [ -f "$1" ]; then
        select_gate self-test:test-ci-result.py
        select_gate self-test:test-ci-result.py-mutations
      fi
      ;;
    .github/scripts/test-*)
      find_gate "self-test:${1#.github/scripts/}"
      if [ "$GATE" -ge 0 ] && [ -f "$1" ]; then
        select_position "$GATE"
      fi
      ;;
  esac
}

# Selects workflow-invariants and the self-test of the check it runs. The
# self-test runs check-workflow-invariants.py on copies of rust-toolchain.toml,
# .config/nextest.toml, the workflows, action files, and scripts that the check
# reads. A change to any of them can break the self-test.
select_invariant_gates() {
  select_gate workflow-invariants
  select_gate self-test:test-check-workflow-invariants.py
}

# Selects the gates that a change to path $1 triggers. Records a Rust path in
# $SCRATCH/rust for the package planner, and an existing shell script in
# $SCRATCH/shell as an operand of the shellcheck-changed gate.
select_for_path() {
  local path=$1
  case "$path" in
    changelog.d/* | .github/scripts/changelog.py | .github/scripts/test-changelog.py) select_gate changelog ;;
  esac
  case "$path" in
    Cargo.toml | */Cargo.toml | Cargo.lock | .github/workflows/* | .github/actions/* | .github/scripts/* | Cross.toml | .cargo/config* | */.cargo/config* | */build.rs | crates/*.rs | tests/*.rs | examples/*.rs | docs/maintainers/building.md)
      select_gate feature-discipline
      select_gate self-test:test-check-feature-discipline.py
      select_gate consolidation
      select_gate serial-order
      ;;
  esac
  case "$path" in
    .github/workflows/* | .github/actions/* | .github/scripts/*)
      select_gate self-test:test-check-consolidation.py
      select_gate self-test:test-check-serial-order.py
      select_gate self-test:test-check-serial-order.py-mutations
      ;;
  esac
  case "$path" in
    .github/scripts/check-binary-marker.sh) select_gate self-test:test-check-binary-marker.sh; select_gate self-test:test-release-checks.sh ;;
    .github/scripts/check-packaged-markers.sh | .github/scripts/release/check-host.sh | .github/scripts/release/verify-*.sh | .github/scripts/release/sodium.sh) select_gate self-test:test-release-checks.sh ;;
    .github/scripts/check-provenance.py | .github/scripts/fixtures/*) select_gate self-test:test-check-provenance.py ;;
    .github/scripts/proof-matrix.toml | .github/scripts/check-proof-matrix.py) select_gate proof-matrix; select_gate proof-matrix:feature-on ;;
  esac
  case "$path" in
    .github/workflows/publish.yml | .github/scripts/check-provenance.py | .github/scripts/fixtures/SHA256SUMS | .github/scripts/fixtures/stellar-agent-0.1.0-alpha.12.intoto.jsonl) select_gate self-test:test-publish-release-evidence.py ;;
  esac
  case "$path" in
    .github/workflows/*.yml | .github/workflows/*.yaml | .github/actions/* | .github/labels.yml) select_gate actionlint ;;
  esac
  case "$path" in
    rust-toolchain.toml | .config/nextest.toml | .github/actions/* | .github/workflows/*.yml | .github/workflows/*.yaml) select_invariant_gates ;;
    .github/scripts/*)
      if is_invariant_script "$path"; then
        select_invariant_gates
      fi
      ;;
  esac
  case "$path" in
    crates/stellar-agent-approval-ui/src/web/* | crates/stellar-agent-approval-ui/src/operator_enroll/web/*)
      select_gate inbox-js
      select_gate mainnet-presence-js
      ;;
    crates/stellar-agent-webauthn-bridge/src/web/* | crates/stellar-agent-approval-remote/src/web/*)
      select_gate inbox-js
      ;;
  esac
  case "$path" in
    .github/scripts/check-production-surface.py) select_gate production-surface ;;
  esac
  case "$path" in
    .github/workflows/ci.yml | .github/workflows/coverage.yml | .github/workflows/release.yml | .github/workflows/release-rehearsal.yml | .github/workflows/publish.yml | .github/workflows/testnet.yml) select_gate self-test:test-install-packages.py ;;
  esac
  case "$path" in
    .github/workflows/ci.yml | .github/workflows/release-rehearsal.yml)
      select_gate self-test:test-check-test-results.py
      select_gate self-test:test-check-test-results.py-mutations
      ;;
  esac
  select_self_tests "$path"
  case "$path" in
    .github/scripts/release/notes.sh | .github/scripts/test-release-notes.sh) select_gate shellcheck-release-notes ;;
    .github/scripts/preflight.sh | .github/scripts/test-preflight.sh) select_gate shellcheck-preflight ;;
    scripts/deploy/*)
      select_gate deploy-shellcheck
      select_gate deploy-harness
      ;;
    .github/scripts/*.sh | .github/actions/*.sh)
      if [ -f "$path" ]; then
        printf '%s\0' "$path" >>"$SCRATCH/shell"
      fi
      ;;
  esac
  case "$path" in
    skills/* | .claude-plugin/*) select_gate skill-source ;;
  esac
  case "$path" in
    "crates/$VENDORED_CRATE/"* | contracts/* | .github/scripts/rebuild-vendored-wasm.sh)
      select_gate vendored-tree-check
      ;;
  esac
  case "$path" in
    crates/* | tests/* | examples/* | Cargo.toml | Cargo.lock | rust-toolchain.toml | \
      rustfmt.toml | Cross.toml | deny.toml)
      select_gate fmt
      select_gate machete
      select_gate clippy
      select_gate rustdoc
      select_gate test
      select_gate feature-on:clippy
      select_gate feature-on:doc
      select_gate feature-on:test
      select_gate feature-on:network
      printf '%s\0' "$path" >>"$SCRATCH/rust"
      ;;
  esac
  # A crate source or test can rename or remove a test the proof matrix names.
  case "$path" in
    crates/*/src/* | crates/*/tests/*)
      select_gate proof-matrix
      select_gate proof-matrix:feature-on
      ;;
  esac
}

# Selects the self-test of check-install-surface.py when a changed path is in
# the surface scope. The self-test injects violations into copies of the
# files that check reads, so a change to one of them can break it. The
# check's own is_scanned decides, so the scope follows the check's file set.
plan_surface_self_test() {
  local selects
  python3 - "$SCRATCH/changed" >"$SCRATCH/surface" <<'PY' || exit 2
import importlib.util
import os
import sys

# bash reads this output, and Python on Windows prints CRLF by default.
sys.stdout.reconfigure(newline="\n")
# Loading the check must not leave a __pycache__ directory in the tree. Its
# dataclasses resolve their module through sys.modules, so the block
# registers the module there before running it.
sys.dont_write_bytecode = True
check = ".github/scripts/check-install-surface.py"
try:
    spec = importlib.util.spec_from_file_location("check_install_surface", check)
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
except Exception as error:
    print(f"preflight: cannot load {check}: {error}", file=sys.stderr)
    raise SystemExit(2)
with open(sys.argv[1], "rb") as stream:
    changed = [os.fsdecode(path) for path in stream.read().split(b"\0") if path]
print(1 if any(module.is_scanned(path) for path in changed) else 0)
PY
  IFS= read -r selects <"$SCRATCH/surface"
  if [ "$selects" = 1 ]; then
    select_gate self-test:test-check-install-surface.py
  fi
}

# Replaces clippy, rustdoc, test, and doctest commands with per-package
# commands when every changed Rust path belongs to a workspace member, and
# sets LIBRARY_DOCTESTS to 0 when no selected package has a library target.
# Selects the production boundary proof and Friendbot tests when their
# packages or the workspace apply.
plan_rust_gates() {
  local clippy rustdoc command production_surface test_support on_clippy on_doc on_test doctest on_doctest
  # Any planner failure, an unexpected exception included, exits 2.
  python3 - "$OFFLINE_FEATURES" "$VENDORED_CRATE" "$TEST_SUPPORT_CRATE" "$SCRATCH/rust" \
    >"$SCRATCH/plan" <<'PY' || exit 2
import pathlib
import posixpath
import shlex
import sys
import tomllib

# bash reads this output, and Python on Windows prints CRLF by default.
sys.stdout.reconfigure(newline="\n")
offline_features = sys.argv[1].split(",")
vendored_crate = sys.argv[2]
test_support_crate = sys.argv[3]
with open(sys.argv[4], "rb") as stream:
    changed = [path.decode("utf-8", "surrogateescape") for path in stream.read().split(b"\0") if path]


def fail(message):
    print(f"preflight: {message}", file=sys.stderr)
    raise SystemExit(2)


def load(path):
    try:
        with open(path, "rb") as stream:
            return tomllib.load(stream)
    except (OSError, tomllib.TOMLDecodeError) as error:
        fail(f"cannot read {path}: {error}")


workspace = load("Cargo.toml").get("workspace", {})
members = []
for pattern in workspace.get("members", []):
    if any(character in pattern for character in "*?["):
        members.extend(sorted(path.as_posix() for path in pathlib.Path().glob(pattern) if path.is_dir()))
    else:
        members.append(posixpath.normpath(pattern))
excluded = {posixpath.normpath(path) for path in workspace.get("exclude", [])}
members = [member for member in members if member not in excluded]

# A member whose manifest the change deletes has no package; a path under it
# selects the workspace command.
names = {}
manifests = {}
for member in members:
    manifest = f"{member}/Cargo.toml"
    if manifest in changed and not pathlib.Path(manifest).exists():
        continue
    data = load(manifest)
    package = data.get("package")
    name = package.get("name") if isinstance(package, dict) else None
    if not isinstance(name, str):
        fail(f"cannot read {manifest}: no package name")
    names[member] = name
    manifests[member] = data


def owner(path):
    containing = [member for member in members if path.startswith(member + "/")]
    return names.get(max(containing, key=len)) if containing else None


# The output has ten lines: clippy, rustdoc, and test commands; two
# fixed-command test flags; feature-on clippy, rustdoc, and test commands;
# then the doctest and feature-on doctest commands. The flags are 1 when
# applicable, else 0, ordered as the production boundary proof and
# test-support Friendbot tests. Empty command lines retain the workspace
# commands; empty doctest lines after a test command mean that no selected
# package has a library target.
owners = []
for path in changed:
    name = owner(path)
    if name is None:
        print()
        print()
        print()
        print(1)
        print(1)
        print()
        print()
        print()
        print()
        print()
        raise SystemExit(0)
    if name not in owners:
        owners.append(name)

shared = workspace.get("dependencies", {})


def dependency_tables(manifest):
    yield manifest.get("dependencies", {})
    yield manifest.get("dev-dependencies", {})
    yield manifest.get("build-dependencies", {})
    for platform in manifest.get("target", {}).values():
        yield platform.get("dependencies", {})
        yield platform.get("dev-dependencies", {})
        yield platform.get("build-dependencies", {})


def member_of(member, key, entry):
    if not isinstance(entry, dict):
        return None
    if "path" in entry:
        return names.get(posixpath.normpath(posixpath.join(member, entry["path"])))
    inherited = shared.get(key)
    if entry.get("workspace") is True and isinstance(inherited, dict) and "path" in inherited:
        return names.get(posixpath.normpath(inherited["path"]))
    return None


dependents = set()
for member, manifest in manifests.items():
    try:
        for table in dependency_tables(manifest):
            for key, entry in table.items():
                if member_of(member, key, entry) in owners:
                    dependents.add(names[member])
    except (AttributeError, TypeError) as error:
        fail(f"cannot read {member}/Cargo.toml: {error}")
selected = owners + sorted(dependents - set(owners))
# The MCP tests start the stellar-agent executable of the CLI package, so a
# selection with the MCP package builds the CLI too.
if "stellar-agent-mcp" in selected and "stellar-agent-cli" not in selected:
    selected.append("stellar-agent-cli")
declared = set()
for member, manifest in manifests.items():
    if names[member] in selected:
        feature_table = manifest.get("features", {})
        if not isinstance(feature_table, dict):
            fail(f"cannot read {member}/Cargo.toml: [features] is not a table")
        declared.update(feature_table)
features = [feature for feature in offline_features if feature in declared]

packages = []
for package in selected:
    packages += ["-p", package]
all_features = sorted(declared - {"default", "mainnet-write"})
feature_args = ["--features", ",".join(all_features)] if all_features else []
print(shlex.join(["cargo", "clippy", *packages, "--all-targets", "--no-default-features", *feature_args,
                  "--", "-D", "warnings"]))
print('RUSTDOCFLAGS="-D warnings" ' + shlex.join(["cargo", "doc", "--no-deps", *packages, "--no-default-features",
                                                  *feature_args]))
command = ["cargo", "test", *packages]
print(shlex.join(command + ["--no-default-features"] + (["--features", ",".join(features)] if features else [])))
print(1 if vendored_crate in selected or "stellar-agent-core" in selected else 0)
print(1 if test_support_crate in selected else 0)
on_features = (["mainnet-write"] if "mainnet-write" in declared else []) + all_features
on_args = ["--features", ",".join(on_features)] if on_features else []
print(shlex.join(["cargo", "clippy", *packages, "--all-targets", *on_args, "--", "-D", "warnings"]))
print('RUSTDOCFLAGS="-D warnings" ' + shlex.join(["cargo", "doc", "--no-deps", *packages, *on_args]))
on_test = (["mainnet-write"] if "mainnet-write" in declared else []) + features
print(shlex.join(command + (["--features", ",".join(on_test)] if on_test else [])))


# cargo test --doc builds library targets only: a [lib] table, or src/lib.rs
# unless the package sets autolib = false.
def has_library(member, manifest):
    package = manifest.get("package", {})
    return "lib" in manifest or (package.get("autolib") is not False
                                 and pathlib.Path(member, "src/lib.rs").is_file())


library_names = {names[member] for member, manifest in manifests.items() if has_library(member, manifest)}
libraries = [package for package in selected if package in library_names]
if libraries:
    library_declared = set()
    for member, manifest in manifests.items():
        if names[member] in libraries:
            library_declared.update(manifest.get("features", {}))
    library_packages = []
    for package in libraries:
        library_packages += ["-p", package]
    doc_features = [feature for feature in offline_features if feature in library_declared]
    print(shlex.join(["cargo", "test", *library_packages, "--no-default-features"]
                     + (["--features", ",".join(doc_features)] if doc_features else []) + ["--doc"]))
    on_doc_features = (["mainnet-write"] if "mainnet-write" in library_declared else []) + doc_features
    print(shlex.join(["cargo", "test", *library_packages]
                     + (["--features", ",".join(on_doc_features)] if on_doc_features else []) + ["--doc"]))
else:
    print()
    print()
PY
  {
    IFS= read -r clippy && IFS= read -r rustdoc &&
      IFS= read -r command && IFS= read -r production_surface &&
      IFS= read -r test_support &&
      IFS= read -r on_clippy && IFS= read -r on_doc && IFS= read -r on_test &&
      IFS= read -r doctest && IFS= read -r on_doctest
  } <"$SCRATCH/plan"
  if [ -n "$command" ]; then
    find_gate clippy
    REG_CMD[GATE]=$clippy
    find_gate rustdoc
    REG_CMD[GATE]=$rustdoc
    find_gate test
    REG_CMD[GATE]=$command
    find_gate feature-on:clippy
    REG_CMD[GATE]=$on_clippy
    find_gate feature-on:doc
    REG_CMD[GATE]=$on_doc
    find_gate feature-on:test
    REG_CMD[GATE]=$on_test
    if [ -n "$doctest" ]; then
      find_gate doctest
      REG_CMD[GATE]=$doctest
      find_gate feature-on:doctest
      REG_CMD[GATE]=$on_doctest
    else
      LIBRARY_DOCTESTS=0
    fi
  fi
  if [ "$production_surface" = 1 ]; then
    select_gate production-surface
  fi
  if [ "$test_support" = 1 ]; then
    select_gate test-support-friendbot
  fi
}

# Appends the changed shell scripts to the shellcheck-changed command, each
# rendered with shlex.quote, and selects the gate. SHELLCHECK_ARGV holds the
# command words and the original pathnames, which execution passes as
# separate arguments.
plan_shellcheck_changed() {
  local path rendered
  python3 - "$SCRATCH/shell" >"$SCRATCH/rendered" <<'PY'
import os
import shlex
import sys

with open(sys.argv[1], "rb") as stream:
    paths = [os.fsdecode(path) for path in stream.read().split(b"\0") if path]
sys.stdout.buffer.write(os.fsencode(" ".join(shlex.quote(path) for path in paths)))
PY
  rendered=$(cat "$SCRATCH/rendered")
  find_gate shellcheck-changed
  read -r -a SHELLCHECK_ARGV <<<"${REG_CMD[GATE]}"
  while IFS= read -r -d '' path; do
    SHELLCHECK_ARGV+=("$path")
  done <"$SCRATCH/shell"
  REG_CMD[GATE]="${REG_CMD[GATE]} $rendered"
  select_gate shellcheck-changed
}

# Sets SELECTED_POSITIONS to the registry positions of the selected gates, in
# order and each once.
plan() {
  local full=$1 quick=$2 no_suites=$3 path position id
  SELECTED=""
  LIBRARY_DOCTESTS=1
  if [ "$quick" -eq 1 ]; then
    for id in docs-style install-surface docs-reads changelog feature-discipline \
      fmt clippy rustdoc feature-on:clippy feature-on:doc; do
      select_gate "$id"
    done
    SELECTED_POSITIONS=$(printf '%s' "$SELECTED" | sort -nu)
    return
  fi
  : >"$SCRATCH/rust"
  : >"$SCRATCH/shell"
  INVARIANT_SCRIPTS=$(invariant_script_paths)
  select_gate docs-style
  select_gate install-surface
  select_gate gate-tool-versions
  select_gate docs-reads
  while IFS= read -r -d '' path; do
    select_for_path "$path"
  done <"$SCRATCH/changed"
  if [ "$full" -eq 1 ]; then
    position=0
    while [ "$position" -lt "$REG_COUNT" ]; do
      if [ "${REG_ID[position]}" != shellcheck-changed ]; then
        select_position "$position"
      fi
      position=$((position + 1))
    done
  else
    plan_surface_self_test
    if [ -s "$SCRATCH/rust" ]; then
      plan_rust_gates
    fi
  fi
  if [ -s "$SCRATCH/shell" ]; then
    plan_shellcheck_changed
  fi
  apply_suite_mode "$no_suites"
  SELECTED_POSITIONS=$(printf '%s' "$SELECTED" | sort -n | uniq)
}

# Applies test suite mode $1 to the positions in SELECTED. With --no-suites
# (1), test and feature-on:test become their doctest rows, which need a
# selected library target, and the Friendbot unit tests, the coverage runs,
# and their floor checks leave the selection. Without it (0), the doctest rows
# leave the selection, since both test rows already run the doctests.
apply_suite_mode() {
  local position id kept=""
  for position in $SELECTED; do
    id=${REG_ID[position]}
    case "$1:$id" in
      1:test | 1:feature-on:test)
        if [ "$LIBRARY_DOCTESTS" -eq 1 ]; then
          find_gate "${id%test}doctest"
          kept+="$GATE"$'\n'
        fi
        ;;
      1:test-support-friendbot) ;;
      1:coverage | 1:coverage-floors | 1:coverage:feature-on | 1:coverage-floors:feature-on) ;;
      0:doctest | 0:feature-on:doctest) ;;
      *) kept+="$position"$'\n' ;;
    esac
  done
  SELECTED=$kept
}

# Prints the version that a "tool: <tool>@<version>" line of workflow $1 pins
# for tool $2, or nothing.
tool_pin() {
  awk -v tool="$2" '$1 == "tool:" && index($2, tool "@") == 1 {
    print substr($2, length(tool) + 2)
    exit
  }' "$1" 2>/dev/null || true
}

# Prints the actionlint version of the release archive that workflow $1
# downloads, or nothing.
actionlint_pin() {
  awk 'match($0, /releases\/download\/v[0-9][^\/]*\/actionlint_/) {
    version = substr($0, RSTART, RLENGTH)
    sub(/^releases\/download\/v/, "", version)
    sub(/\/actionlint_$/, "", version)
    print version
    exit
  }' "$1" 2>/dev/null || true
}

# Prints the Node versions that the jobs of ci.yml set up, joined by "or".
node_version() {
  awk '$1 == "node-version:" { print $2 }' .github/workflows/ci.yml 2>/dev/null |
    tr -d "\"'" | sort -u | awk 'NR > 1 { printf " or " } { printf "%s", $0 }'
}

# Prints version $1, or a pointer to file $2 when the version is empty.
version_or_file() {
  if [ -n "$1" ]; then
    printf '%s' "$1"
  else
    printf '<the version in %s>' "$2"
  fi
}

# Prints the install hint for requirement $1. The versions come from the
# files that pin them, so a hint follows a pin change. The actionlint hint
# names the archive pattern because the pinned download is the Linux asset.
install_hint() {
  local ci=.github/workflows/ci.yml coverage=.github/workflows/coverage.yml
  local surface=.github/workflows/install-surface.yml pin
  case "$1" in
    actionlint)
      pin=$(actionlint_pin "$surface")
      echo "brew install actionlint, or the $(version_or_file "$pin" "$surface") release archive for your platform (actionlint_${pin:-<version>}_<os>_<arch>.tar.gz)"
      ;;
    shellcheck)
      echo "brew install shellcheck, or the $(version_or_file "$(tool_pin "$surface" shellcheck)" "$surface") release archive"
      ;;
    cargo) echo "install Rust with rustup from https://rustup.rs" ;;
    cargo-llvm-cov)
      echo "cargo install --locked $1 --version $(version_or_file "$(tool_pin "$coverage" "$1")" "$coverage")"
      ;;
    cargo-machete | cargo-deny | cargo-nextest)
      echo "cargo install --locked $1 --version $(version_or_file "$(tool_pin "$ci" "$1")" "$ci")"
      ;;
    yaml)
      # A Windows virtual environment has Scripts/python.exe and no python3.exe.
      # shellcheck disable=SC2016 # The reader's shell expands $PWD and $PATH.
      case "$(uname -s 2>/dev/null)" in
        MINGW* | MSYS* | CLANGARM64*)
          echo 'python3 -m venv .venv && .venv/Scripts/python.exe -m pip install --require-hashes -r .github/scripts/workflow-check-requirements.txt && cp .venv/Scripts/python.exe .venv/Scripts/python3.exe && export PATH=$PWD/.venv/Scripts:$PATH'
          ;;
        *)
          echo 'python3 -m venv .venv && .venv/bin/python -m pip install --require-hashes -r .github/scripts/workflow-check-requirements.txt && export PATH=$PWD/.venv/bin:$PATH'
          ;;
      esac
      ;;
    jq | zip) echo "brew install $1 or apt-get install $1" ;;
    libudev) echo "apt-get install libudev-dev pkg-config" ;;
    unzip | zipinfo) echo "brew install unzip or apt-get install unzip" ;;
    shasum | perl) echo "brew install perl or apt-get install perl" ;;
    node) echo "install Node $(version_or_file "$(node_version)" "$ci")" ;;
    corepack) echo "npm install --global corepack" ;;
  esac
}

# Prints the first requirement of comma-separated list $1 that this machine
# lacks, or nothing when it has them all.
missing_requirement() {
  local requirement IFS=,
  for requirement in $1; do
    case "$requirement" in
      -) ;;
      yaml)
        python3 -c 'import yaml' >/dev/null 2>&1 || {
          echo "$requirement"
          return 0
        }
        ;;
      cargo-llvm-cov | cargo-machete | cargo-deny | cargo-nextest)
        cargo "${requirement#cargo-}" --version >/dev/null 2>&1 || {
          echo "$requirement"
          return 0
        }
        ;;
      libudev)
        # Only a Linux build links libudev, through hidapi.
        if [ "$(uname -s 2>/dev/null)" = Linux ] && ! pkg-config --exists libudev 2>/dev/null; then
          echo "$requirement"
          return 0
        fi
        ;;
      *)
        command -v "$requirement" >/dev/null 2>&1 || {
          echo "$requirement"
          return 0
        }
        ;;
    esac
  done
}

# Runs the gate at registry position $1 and returns its exit code. The
# commands are registry literals or planner output that shlex.quote renders,
# so eval runs them as written.
execute_gate() {
  if [ "${REG_ID[$1]}" = shellcheck-changed ]; then
    "${SHELLCHECK_ARGV[@]}"
  else
    eval "${REG_CMD[$1]}"
  fi
}

print_list() {
  local position
  for position in $SELECTED_POSITIONS; do
    printf '%s\t%s\n' "${REG_ID[position]}" "${REG_CMD[position]}"
  done
}

# Runs the selected gates in registry order, prints the table, and exits.
# Each floor check reads the report its measurement writes,
# cov-feature-off.json or cov-feature-on.json, so it runs only after that
# measurement ran and passed in this run.
run_gates() {
  local full=$1 position id command missing rc
  local table="" run=0 failed=0 unavailable=0 coverage_written=0 coverage_on_written=0
  for position in $SELECTED_POSITIONS; do
    id=${REG_ID[position]}
    command=${REG_CMD[position]}
    if [ "$id" = coverage-floors ] && [ "$coverage_written" -eq 0 ]; then
      table+="- \`$command\`: not run (no coverage file from this run)"$'\n'
      continue
    fi
    if [ "$id" = coverage-floors:feature-on ] && [ "$coverage_on_written" -eq 0 ]; then
      table+="- \`$command\`: not run (no coverage file from this run)"$'\n'
      continue
    fi
    missing=$(missing_requirement "${REG_REQ[position]}")
    if [ -n "$missing" ]; then
      unavailable=$((unavailable + 1))
      table+="- \`$command\`: unavailable ($missing: $(install_hint "$missing"))"$'\n'
      continue
    fi
    printf '=== %s: %s\n' "$id" "$command"
    rc=0
    execute_gate "$position" </dev/null || rc=$?
    printf 'RC=%s\n' "$rc"
    run=$((run + 1))
    if [ "$rc" -ne 0 ]; then
      failed=$((failed + 1))
    elif [ "$id" = coverage ]; then
      coverage_written=1
    elif [ "$id" = coverage:feature-on ]; then
      coverage_on_written=1
    fi
    table+="- \`$command\`: exit $rc"$'\n'
  done
  if [ "$full" -eq 0 ]; then
    for id in interop:mpp interop:sdk-v17; do
      find_gate "$id"
      table+="- \`${REG_CMD[GATE]}\`: not run (--full; needs Node $(version_or_file "$(node_version)" .github/workflows/ci.yml) and Corepack)"$'\n'
    done
  fi
  printf '\n%s' "$table"
  printf 'preflight: %s gates run, %s failed, %s unavailable\n' "$run" "$failed" "$unavailable"
  if [ "$failed" -eq 0 ] && [ "$unavailable" -eq 0 ]; then
    PREFLIGHT_DONE=1
    exit 0
  fi
  exit 1
}

main() {
  local full=0 quick=0 no_suites=0 base_given=0 list=0 top tmp_root
  BASE=""
  while [ "$#" -gt 0 ]; do
    case "$1" in
      --base)
        base_given=1
        if [ "$#" -lt 2 ]; then
          usage
        fi
        BASE=$2
        shift 2
        ;;
      --full)
        full=1
        shift
        ;;
      --quick)
        quick=1
        shift
        ;;
      --no-suites)
        no_suites=1
        shift
        ;;
      --list)
        list=1
        shift
        ;;
      *) usage ;;
    esac
  done
  if [ "$quick" -eq 1 ] && { [ "$full" -eq 1 ] || [ "$base_given" -eq 1 ]; }; then
    usage
  fi
  check_prerequisites
  top=$(git rev-parse --show-toplevel 2>/dev/null) || die "not inside a Git checkout"
  cd "$top"
  if [ "$quick" -eq 0 ]; then
    resolve_base
  fi
  tmp_root=${TMPDIR:-/tmp}
  SCRATCH=$(mktemp -d "${tmp_root%/}/preflight.XXXXXX")
  PREFLIGHT_DONE=0
  trap 'rc=$?; rm -rf "$SCRATCH"; [ "$rc" -ne 0 ] || [ "${PREFLIGHT_DONE:-}" = 1 ] || rc=70; exit "$rc"' EXIT
  if [ "$quick" -eq 0 ]; then
    collect_changed_set
  fi
  load_registry
  plan "$full" "$quick" "$no_suites"
  if [ "$list" -eq 1 ]; then
    print_list
    PREFLIGHT_DONE=1
    exit 0
  fi
  run_gates "$full"
}

if [ "${BASH_SOURCE[0]}" = "$0" ]; then
  main "$@"
fi
