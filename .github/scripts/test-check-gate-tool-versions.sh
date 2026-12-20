#!/usr/bin/env bash
# Offline regression checks for check-gate-tool-versions.sh. In the fixture,
# coverage.yml holds the two reference pins of cargo-llvm-cov, one for each
# measurement job, and ci.yml holds those of cargo-machete, cargo-deny, and cargo-nextest.
# The coverage nextest fixtures add the coverage jobs' non-reference pins.
#
# Usage: test-check-gate-tool-versions.sh [--mutations [<control>]]
#
# The default run checks every fixture. --mutations proves that the fixtures
# catch a weakened check: each control disables one part of the check in a
# scratch copy, and each of its fixtures must pass against the original and
# fail its intended assertion against the mutant.
set -euo pipefail

CONTROLS="doc-version workflow-version pin-count reference-count stray-version yaml-comments workflow-yaml action-yml action-yaml"

usage() {
  echo "usage: test-check-gate-tool-versions.sh [--mutations [<control>]]" >&2
  exit 2
}

if [ "$#" -gt 2 ] || { [ "$#" -gt 0 ] && [ "$1" != --mutations ]; }; then
  usage
fi
if [ "$#" -eq 2 ]; then
  case " $CONTROLS " in
    *" $2 "*) CONTROLS=$2 ;;
    *)
      echo "unknown control: $2" >&2
      usage
      ;;
  esac
fi

ROOT=$(cd "$(dirname "$0")/../.." && pwd)
SCRIPT_REL=".github/scripts/check-gate-tool-versions.sh"
CHECKER="$ROOT/$SCRIPT_REL"
tmp_root=${TMPDIR:-/tmp}
TMP=$(mktemp -d "${tmp_root%/}/test-check-gate-tool-versions.XXXXXX")
DONE=0
trap 'rc=$?; rm -rf "$TMP"; [ "$rc" -ne 0 ] || [ "${DONE:-}" = 1 ] || rc=70; exit "$rc"' EXIT

# Writes a fixture with matching pins and a copy of CHECKER to directory `$1`.
make_fixture() {
  local dir="$1"
  mkdir -p "$dir/.github/scripts" "$dir/.github/workflows" "$dir/docs/maintainers"
  cp "$CHECKER" "$dir/$SCRIPT_REL"
  cat >"$dir/.github/workflows/ci.yml" <<'EOF'
jobs:
  machete:
    steps:
      - uses: taiki-e/install-action@8ec25d6ca4de8cb6c8261af8377a9b9bab4fa112 # v2.91.5
        with:
          tool: cargo-machete@0.9.2
  deny:
    steps:
      - uses: taiki-e/install-action@8ec25d6ca4de8cb6c8261af8377a9b9bab4fa112 # v2.91.5
        with:
          tool: cargo-deny@0.19.9
  nextest:
    steps:
      - uses: taiki-e/install-action@8ec25d6ca4de8cb6c8261af8377a9b9bab4fa112 # v2.91.5
        with:
          tool: cargo-nextest@0.9.152
  nextest-off:
    steps:
      - uses: taiki-e/install-action@8ec25d6ca4de8cb6c8261af8377a9b9bab4fa112 # v2.91.5
        with:
          tool: cargo-nextest@0.9.152
EOF
  cat >"$dir/.github/workflows/coverage.yml" <<'EOF'
jobs:
  coverage-off:
    steps:
      - uses: taiki-e/install-action@8ec25d6ca4de8cb6c8261af8377a9b9bab4fa112 # v2.91.5
        with:
          tool: cargo-llvm-cov@0.8.7
  coverage-on:
    steps:
      - uses: taiki-e/install-action@8ec25d6ca4de8cb6c8261af8377a9b9bab4fa112 # v2.91.5
        with:
          tool: cargo-llvm-cov@0.8.7
EOF
  cat >"$dir/.github/workflows/release.yml" <<'EOF'
jobs:
  release:
    steps:
      # The release cut checks the dependency graph with cargo-deny again.
      - name: Check cargo-deny
        uses: taiki-e/install-action@8ec25d6ca4de8cb6c8261af8377a9b9bab4fa112 # v2.91.5
        with:
          tool: cargo-deny@0.19.9
      - run: cargo deny check
EOF
  cat >"$dir/docs/maintainers/building.md" <<'EOF'
cargo install --locked cargo-llvm-cov --version 0.8.7
cargo install --locked cargo-machete --version 0.9.2
cargo install --locked cargo-deny --version 0.19.9
cargo install --locked cargo-nextest --version 0.9.152
EOF
}

# Runs the check in fixture `$1` and requires it to pass with its summary line
# as the only output.
expect_pass() {
  local dir="$1"
  if ! bash "$dir/$SCRIPT_REL" >"$dir.out" 2>&1 || ! grep -q "versions match" "$dir.out" ||
    [ "$(wc -l <"$dir.out")" -ne 1 ]; then
    echo "$(basename "$dir") unexpectedly failed:" >&2
    cat "$dir.out" >&2
    exit 1
  fi
}

# Runs the check in fixture `$1` and requires it to fail with output that
# contains each further argument as a fixed string.
expect_fail() {
  local dir="$1" message
  shift
  if bash "$dir/$SCRIPT_REL" >"$dir.out" 2>&1; then
    echo "$(basename "$dir") unexpectedly passed" >&2
    exit 1
  fi
  for message in "$@"; do
    if ! grep -qF -- "$message" "$dir.out"; then
      echo "$(basename "$dir") failed without '${message}':" >&2
      cat "$dir.out" >&2
      exit 1
    fi
  done
}

# Runs the check in fixture `$1` and requires exit status 1 with output equal
# to `$2` plus a final newline, byte for byte.
expect_exact_fail() {
  local dir="$1" expected="$2" rc=0
  bash "$dir/$SCRIPT_REL" >"$dir.out" 2>&1 || rc=$?
  if [ "$rc" -ne 1 ] || ! printf '%s\n' "$expected" | cmp -s - "$dir.out"; then
    echo "$(basename "$dir") exited ${rc}, expected 1 with exactly:" >&2
    printf '%s\n' "$expected" >&2
    echo "output:" >&2
    cat "$dir.out" >&2
    exit 1
  fi
}

# Requires fixture file `$1` to contain the fixed string `$2`, so a fixture
# edit that did not apply fails the self-test.
require_text() {
  if ! grep -qF -- "$2" "$1"; then
    echo "fixture edit not applied: $1 lacks '$2'" >&2
    exit 1
  fi
}

# Matching versions pass.
fixture_match() {
  make_fixture "$TMP/match"
  expect_pass "$TMP/match"
}

# A version bumped in building.md but not ci.yml fails, naming the tool.
fixture_mismatch_doc() {
  make_fixture "$TMP/mismatch-doc"
  sed -i.bak 's/cargo-machete --version 0.9.2/cargo-machete --version 0.9.1/' "$TMP/mismatch-doc/docs/maintainers/building.md"
  expect_fail "$TMP/mismatch-doc" "cargo-machete version mismatch" \
    ".github/workflows/ci.yml:6 pins 0.9.2" "docs/maintainers/building.md:2 pins 0.9.1"
}

# A cargo-llvm-cov version bumped in building.md but not coverage.yml fails
# with exactly one mismatch that names the coverage.yml reference pin first.
fixture_mismatch_doc_llvm_cov() {
  make_fixture "$TMP/mismatch-doc-llvm-cov"
  sed -i.bak 's/cargo-llvm-cov --version 0.8.7/cargo-llvm-cov --version 0.8.6/' \
    "$TMP/mismatch-doc-llvm-cov/docs/maintainers/building.md"
  expect_exact_fail "$TMP/mismatch-doc-llvm-cov" "error: cargo-llvm-cov version mismatch:
  .github/workflows/coverage.yml:6 pins 0.8.7
  docs/maintainers/building.md:1 pins 0.8.6"
}

# A version bumped in ci.yml but not building.md fails, naming the tool.
fixture_mismatch_ci() {
  make_fixture "$TMP/mismatch-ci"
  sed -i.bak 's/cargo-deny@0.19.9/cargo-deny@0.19.10/' "$TMP/mismatch-ci/.github/workflows/ci.yml"
  expect_fail "$TMP/mismatch-ci" "cargo-deny version mismatch" \
    ".github/workflows/ci.yml:11 pins 0.19.10" "docs/maintainers/building.md:3 pins 0.19.9"
}

# A version bumped in another workflow alone fails, naming that workflow.
fixture_mismatch_release() {
  make_fixture "$TMP/mismatch-release"
  sed -i.bak 's/cargo-deny@0.19.9/cargo-deny@0.19.10/' "$TMP/mismatch-release/.github/workflows/release.yml"
  expect_fail "$TMP/mismatch-release" "cargo-deny version mismatch" \
    ".github/workflows/ci.yml:11 pins 0.19.9" ".github/workflows/release.yml:8 pins 0.19.10"
}

# The check compares ci.yml with the coverage.yml reference pin of
# cargo-llvm-cov and prints exactly that one mismatch.
fixture_llvm_cov_in_ci() {
  make_fixture "$TMP/llvm-cov-in-ci"
  printf '  coverage:\n    steps:\n      - uses: taiki-e/install-action@8ec25d6ca4de8cb6c8261af8377a9b9bab4fa112 # v2.91.5\n        with:\n          tool: cargo-llvm-cov@0.8.6\n' \
    >>"$TMP/llvm-cov-in-ci/.github/workflows/ci.yml"
  expect_exact_fail "$TMP/llvm-cov-in-ci" "error: cargo-llvm-cov version mismatch:
  .github/workflows/coverage.yml:6 pins 0.8.7
  .github/workflows/ci.yml:26 pins 0.8.6"
}

# The check reads a workflow and an action with the .yaml extension too.
fixture_mismatch_yaml() {
  make_fixture "$TMP/mismatch-yaml"
  printf 'jobs:\n  nightly:\n    steps:\n      - with:\n          tool: cargo-llvm-cov@0.8.6\n' \
    >"$TMP/mismatch-yaml/.github/workflows/nightly.yaml"
  mkdir -p "$TMP/mismatch-yaml/.github/actions/coverage"
  printf 'runs:\n  using: composite\n  steps:\n    - with:\n        tool: cargo-llvm-cov@0.8.5\n' \
    >"$TMP/mismatch-yaml/.github/actions/coverage/action.yaml"
  expect_fail "$TMP/mismatch-yaml" "cargo-llvm-cov version mismatch" \
    ".github/workflows/nightly.yaml:5 pins 0.8.6" ".github/actions/coverage/action.yaml:5 pins 0.8.5"
}

# The check reads composite actions too.
fixture_mismatch_action() {
  make_fixture "$TMP/mismatch-action"
  mkdir -p "$TMP/mismatch-action/.github/actions/lint"
  printf 'runs:\n  using: composite\n  steps:\n    - uses: taiki-e/install-action@8ec25d6ca4de8cb6c8261af8377a9b9bab4fa112 # v2.91.5\n      with:\n        tool: cargo-machete@0.9.3\n' \
    >"$TMP/mismatch-action/.github/actions/lint/action.yml"
  expect_fail "$TMP/mismatch-action" "cargo-machete version mismatch" \
    ".github/actions/lint/action.yml:6 pins 0.9.3"
}

# A pre-release suffix is part of the version.
fixture_prerelease_ci() {
  make_fixture "$TMP/prerelease-ci"
  sed -i.bak 's/cargo-deny@0.19.9/cargo-deny@0.19.9-rc.1/' "$TMP/prerelease-ci/.github/workflows/ci.yml"
  expect_fail "$TMP/prerelease-ci" "cargo-deny version mismatch" \
    ".github/workflows/ci.yml:11 pins 0.19.9-rc.1"
}

# A tool pin removed from ci.yml fails with a "not found" message naming the tool.
fixture_missing_ci() {
  make_fixture "$TMP/missing-ci"
  sed -i.bak '/tool: cargo-deny/d' "$TMP/missing-ci/.github/workflows/ci.yml"
  expect_fail "$TMP/missing-ci" "no 'tool: cargo-deny@<version>' pin found"
  if grep -q "version mismatch" "$TMP/missing-ci.out"; then
    echo "missing-ci compared versions without a ci.yml pin:" >&2
    cat "$TMP/missing-ci.out" >&2
    exit 1
  fi
}

# The cargo-llvm-cov pins removed from coverage.yml fail the same way, naming
# coverage.yml as the reference workflow. The check still reads the other
# files: it reports a stray line in release.yml and compares no version.
fixture_missing_coverage() {
  make_fixture "$TMP/missing-coverage"
  sed -i.bak '/tool: cargo-llvm-cov/d' "$TMP/missing-coverage/.github/workflows/coverage.yml"
  printf '      - run: cargo install --locked cargo-llvm-cov --version 0.8.6\n' \
    >>"$TMP/missing-coverage/.github/workflows/release.yml"
  expect_exact_fail "$TMP/missing-coverage" \
    "error: no 'tool: cargo-llvm-cov@<version>' pin found in .github/workflows/coverage.yml
error: .github/workflows/release.yml:10 names cargo-llvm-cov with a version outside the 'tool: cargo-llvm-cov@<version>' form"
}

# A tool line removed from building.md fails the same way.
fixture_missing_doc() {
  make_fixture "$TMP/missing-doc"
  sed -i.bak '/cargo-llvm-cov --version/d' "$TMP/missing-doc/docs/maintainers/building.md"
  expect_fail "$TMP/missing-doc" "no '--locked cargo-llvm-cov --version <version>' line found"
}

# A second pin of the same tool in ci.yml fails, even at the documented version.
fixture_duplicate_ci() {
  make_fixture "$TMP/duplicate-ci"
  printf '  extra:\n    steps:\n      - uses: taiki-e/install-action@8ec25d6ca4de8cb6c8261af8377a9b9bab4fa112 # v2.91.5\n        with:\n          tool: cargo-deny@0.19.9\n' \
    >>"$TMP/duplicate-ci/.github/workflows/ci.yml"
  expect_fail "$TMP/duplicate-ci" "2 'tool: cargo-deny@<version>' pins found"
}

# The second coverage.yml pin at another version fails with exactly one
# mismatch that names both coverage.yml lines.
REPEAT_MISMATCH="error: cargo-llvm-cov version mismatch:
  .github/workflows/coverage.yml:6 pins 0.8.7
  .github/workflows/coverage.yml:11 pins 0.8.6"
fixture_coverage_repeat_mismatch() {
  make_fixture "$TMP/coverage-repeat-mismatch"
  sed -i.bak '11s/cargo-llvm-cov@0.8.7/cargo-llvm-cov@0.8.6/' \
    "$TMP/coverage-repeat-mismatch/.github/workflows/coverage.yml"
  require_text "$TMP/coverage-repeat-mismatch/.github/workflows/coverage.yml" "tool: cargo-llvm-cov@0.8.6"
  expect_exact_fail "$TMP/coverage-repeat-mismatch" "$REPEAT_MISMATCH"
}

# The mutation accept-any-repeated-pin skips the further reference pins. The
# mutant passes the differing repeat, and the restored check fails it again.
fixture_accept_any_repeated_pin() {
  make_fixture "$TMP/accept-any-repeated-pin"
  sed -i.bak '11s/cargo-llvm-cov@0.8.7/cargo-llvm-cov@0.8.6/' \
    "$TMP/accept-any-repeated-pin/.github/workflows/coverage.yml"
  # shellcheck disable=SC2016 # The sed program matches the literal $PINS of the script.
  sed -i.bak 's#^    done < <(printf '"'"'%s\\n'"'"' "\$PINS" | sed 1d)$#    done </dev/null#' \
    "$TMP/accept-any-repeated-pin/$SCRIPT_REL"
  require_text "$TMP/accept-any-repeated-pin/$SCRIPT_REL" "    done </dev/null"
  bash -n "$TMP/accept-any-repeated-pin/$SCRIPT_REL"
  expect_pass "$TMP/accept-any-repeated-pin"
  cp "$CHECKER" "$TMP/accept-any-repeated-pin/$SCRIPT_REL"
  expect_exact_fail "$TMP/accept-any-repeated-pin" "$REPEAT_MISMATCH"
}

# One coverage.yml pin fails, as coverage.yml pins once for each measurement job.
fixture_coverage_single_pin() {
  make_fixture "$TMP/coverage-single-pin"
  sed -i.bak '7,$d' "$TMP/coverage-single-pin/.github/workflows/coverage.yml"
  expect_exact_fail "$TMP/coverage-single-pin" \
    "error: 1 'tool: cargo-llvm-cov@<version>' pin found in .github/workflows/coverage.yml, expected two"
}

# A third coverage.yml pin fails, even at the documented version.
fixture_coverage_third_pin() {
  make_fixture "$TMP/coverage-third-pin"
  printf '  coverage-extra:\n    steps:\n      - uses: taiki-e/install-action@8ec25d6ca4de8cb6c8261af8377a9b9bab4fa112 # v2.91.5\n        with:\n          tool: cargo-llvm-cov@0.8.7\n' \
    >>"$TMP/coverage-third-pin/.github/workflows/coverage.yml"
  expect_fail "$TMP/coverage-third-pin" "3 'tool: cargo-llvm-cov@<version>' pins found"
}

# A second install line for the same tool in building.md fails the same way.
fixture_duplicate_doc() {
  make_fixture "$TMP/duplicate-doc"
  printf 'cargo install --locked cargo-machete --version 0.9.2\n' >>"$TMP/duplicate-doc/docs/maintainers/building.md"
  expect_fail "$TMP/duplicate-doc" "2 '--locked cargo-machete --version <version>' lines found"
}

# An install line without --locked does not count as the documented pin.
fixture_unlocked_doc() {
  make_fixture "$TMP/unlocked-doc"
  sed -i.bak 's/cargo install --locked cargo-deny/cargo install cargo-deny/' "$TMP/unlocked-doc/docs/maintainers/building.md"
  expect_fail "$TMP/unlocked-doc" "no '--locked cargo-deny --version <version>' line found" \
    "docs/maintainers/building.md:3 names cargo-deny with a version outside"
}

# An install line with its flags in another order fails the same way.
fixture_flag_order_doc() {
  make_fixture "$TMP/flag-order-doc"
  sed -i.bak 's/--locked cargo-deny --version 0.19.9/cargo-deny --version 0.19.9 --locked/' \
    "$TMP/flag-order-doc/docs/maintainers/building.md"
  expect_fail "$TMP/flag-order-doc" "no '--locked cargo-deny --version <version>' line found" \
    "docs/maintainers/building.md:3 names cargo-deny with a version outside"
}

# An install line with the --vers alias fails the same way.
fixture_vers_alias_doc() {
  make_fixture "$TMP/vers-alias-doc"
  sed -i.bak 's/cargo-deny --version 0.19.9/cargo-deny --vers 0.19.9/' "$TMP/vers-alias-doc/docs/maintainers/building.md"
  expect_fail "$TMP/vers-alias-doc" "no '--locked cargo-deny --version <version>' line found" \
    "docs/maintainers/building.md:3 names cargo-deny with a version outside"
}

# An install line continued onto a second line fails as not found.
fixture_continuation_doc() {
  make_fixture "$TMP/continuation-doc"
  sed -i.bak 's/--locked cargo-deny --version 0.19.9/--locked cargo-deny \\\
  --version 0.19.9/' "$TMP/continuation-doc/docs/maintainers/building.md"
  expect_fail "$TMP/continuation-doc" "no '--locked cargo-deny --version <version>' line found"
}

# A version named in prose next to the install line fails, naming the line.
fixture_prose_doc() {
  make_fixture "$TMP/prose-doc"
  cat >>"$TMP/prose-doc/docs/maintainers/building.md" <<'EOF'
To test a fix, install `cargo-deny@0.20.0` first.
EOF
  expect_fail "$TMP/prose-doc" \
    "docs/maintainers/building.md:5 names cargo-deny with a version outside the '--locked cargo-deny --version <version>' form"
}

# A second pin in another line shape in ci.yml fails once, naming the line.
fixture_stray_ci() {
  make_fixture "$TMP/stray-ci"
  printf '      - run: cargo install --locked cargo-deny --version 0.19.9\n' >>"$TMP/stray-ci/.github/workflows/ci.yml"
  expect_fail "$TMP/stray-ci" \
    ".github/workflows/ci.yml:22 names cargo-deny with a version outside the 'tool: cargo-deny@<version>' form"
  if [ "$(grep -c 'ci.yml:22 names' "$TMP/stray-ci.out")" -ne 1 ]; then
    echo "stray-ci reported the line more than once:" >&2
    cat "$TMP/stray-ci.out" >&2
    exit 1
  fi
}

# One tool: line for two tools fails for both, as neither has a line of its own.
fixture_combined_ci() {
  make_fixture "$TMP/combined-ci"
  sed -i.bak -e '/tool: cargo-machete/d' \
    -e 's/tool: cargo-deny@0.19.9/tool: cargo-machete@0.9.2,cargo-deny@0.19.9/' \
    "$TMP/combined-ci/.github/workflows/ci.yml"
  expect_fail "$TMP/combined-ci" \
    "no 'tool: cargo-machete@<version>' pin found" "no 'tool: cargo-deny@<version>' pin found"
}

# A v-prefixed version is not a pin.
fixture_v_prefix_ci() {
  make_fixture "$TMP/v-prefix-ci"
  sed -i.bak 's/cargo-deny@0.19.9/cargo-deny@v0.19.9/' "$TMP/v-prefix-ci/.github/workflows/ci.yml"
  expect_fail "$TMP/v-prefix-ci" "no 'tool: cargo-deny@<version>' pin found" \
    ".github/workflows/ci.yml:11 names cargo-deny with a version outside"
}

# The check ignores a commented-out pin: a stale one before the real pin passes,
# and one in place of the real pin fails as not found.
fixture_commented_ci() {
  make_fixture "$TMP/commented-ci"
  sed -i.bak 's/^\( *\)tool: cargo-deny@0.19.9/\1# tool: cargo-deny@0.19.8\
\1tool: cargo-deny@0.19.9/' "$TMP/commented-ci/.github/workflows/ci.yml"
  require_text "$TMP/commented-ci/.github/workflows/ci.yml" "# tool: cargo-deny@0.19.8"
  expect_pass "$TMP/commented-ci"
}

fixture_commented_only_ci() {
  make_fixture "$TMP/commented-only-ci"
  sed -i.bak 's/tool: cargo-deny@0.19.9/# tool: cargo-deny@0.19.9/' "$TMP/commented-only-ci/.github/workflows/ci.yml"
  expect_fail "$TMP/commented-only-ci" "no 'tool: cargo-deny@<version>' pin found"
}

# A commented-out install line in building.md fails, as readers of the guide
# see it.
fixture_commented_doc() {
  make_fixture "$TMP/commented-doc"
  printf '# cargo install --locked cargo-deny --version 0.19.8\n' >>"$TMP/commented-doc/docs/maintainers/building.md"
  expect_fail "$TMP/commented-doc" \
    "docs/maintainers/building.md:5 names cargo-deny with a version outside"
}

# A pin with a trailing YAML comment passes.
fixture_trailing_comment_ci() {
  make_fixture "$TMP/trailing-comment-ci"
  sed -i.bak 's/tool: cargo-deny@0.19.9/tool: cargo-deny@0.19.9 # pinned/' "$TMP/trailing-comment-ci/.github/workflows/ci.yml"
  require_text "$TMP/trailing-comment-ci/.github/workflows/ci.yml" "tool: cargo-deny@0.19.9 # pinned"
  expect_pass "$TMP/trailing-comment-ci"
}

# A tool whose name starts or ends with a gate tool's name is a different tool.
fixture_other_tool() {
  make_fixture "$TMP/other-tool"
  printf '  wasm:\n    steps:\n      - uses: taiki-e/install-action@8ec25d6ca4de8cb6c8261af8377a9b9bab4fa112 # v2.91.5\n        with:\n          tool: wasm-cargo-deny@2.0.0\n' \
    >>"$TMP/other-tool/.github/workflows/ci.yml"
  printf 'cargo install --locked cargo-deny-ext --version 2.0.0\n' >>"$TMP/other-tool/docs/maintainers/building.md"
  expect_pass "$TMP/other-tool"
}

# One run reports every problem.
fixture_all_problems() {
  make_fixture "$TMP/all-problems"
  sed -i.bak 's/cargo-machete --version 0.9.2/cargo-machete --version 0.9.1/' "$TMP/all-problems/docs/maintainers/building.md"
  sed -i.bak 's/cargo-deny@0.19.9/cargo-deny@0.19.10/' "$TMP/all-problems/.github/workflows/release.yml"
  expect_fail "$TMP/all-problems" "cargo-machete version mismatch" "cargo-deny version mismatch"
}

# Nextest's two CI pins and documented install are part of the registry.
fixture_nextest_missing() {
  make_fixture "$TMP/nextest-missing"
  sed -i.bak '/tool: cargo-nextest/d' "$TMP/nextest-missing/.github/workflows/ci.yml"
  expect_fail "$TMP/nextest-missing" "no 'tool: cargo-nextest@<version>' pin found"
}

fixture_nextest_mismatch() {
  make_fixture "$TMP/nextest-mismatch"
  sed -i.bak 's/cargo-nextest --version 0.9.152/cargo-nextest --version 0.9.151/' "$TMP/nextest-mismatch/docs/maintainers/building.md"
  expect_fail "$TMP/nextest-mismatch" "cargo-nextest version mismatch"
}

# Each feature state pins nextest once, at the same version.
fixture_nextest_single() {
  make_fixture "$TMP/nextest-single"
  sed -i.bak '17,$d' "$TMP/nextest-single/.github/workflows/ci.yml"
  expect_fail "$TMP/nextest-single" "1 'tool: cargo-nextest@<version>' pin found" "expected two"
}

fixture_nextest_third() {
  make_fixture "$TMP/nextest-third"
  printf '  extra:\n    steps:\n      - uses: taiki-e/install-action@8ec25d6ca4de8cb6c8261af8377a9b9bab4fa112 # v2.91.5\n        with:\n          tool: cargo-nextest@0.9.152\n' \
    >>"$TMP/nextest-third/.github/workflows/ci.yml"
  expect_fail "$TMP/nextest-third" "3 'tool: cargo-nextest@<version>' pins found"
}

fixture_nextest_second_version() {
  make_fixture "$TMP/nextest-second-version"
  sed -i.bak '21s/0.9.152/0.9.151/' "$TMP/nextest-second-version/.github/workflows/ci.yml"
  expect_fail "$TMP/nextest-second-version" "cargo-nextest version mismatch"
}

# The coverage jobs pin nextest outside its reference workflow: each pin
# carries the reference version and leaves the reference count unchanged.
COVERAGE_NEXTEST='      - uses: taiki-e/install-action@8ec25d6ca4de8cb6c8261af8377a9b9bab4fa112 # v2.91.5\n        with:\n          tool: cargo-nextest@%s\n'
fixture_coverage_nextest() {
  make_fixture "$TMP/coverage-nextest"
  for version in 0.9.152 0.9.152; do
    # shellcheck disable=SC2059 # The fixture step is the format.
    printf "$COVERAGE_NEXTEST" "$version" >>"$TMP/coverage-nextest/.github/workflows/coverage.yml"
  done
  expect_pass "$TMP/coverage-nextest"
}

fixture_coverage_nextest_mismatch() {
  make_fixture "$TMP/coverage-nextest-mismatch"
  for version in 0.9.152 0.9.151; do
    # shellcheck disable=SC2059 # The fixture step is the format.
    printf "$COVERAGE_NEXTEST" "$version" >>"$TMP/coverage-nextest-mismatch/.github/workflows/coverage.yml"
  done
  expect_fail "$TMP/coverage-nextest-mismatch" "cargo-nextest version mismatch" \
    ".github/workflows/coverage.yml:17 pins 0.9.151"
}

# Runs fixture `$1` with the checker `$2` in scratch directory `$3`. Sets
# FIXTURE_RC to its exit status and FIXTURE_LOG to its output.
run_fixture() {
  local name="$1" CHECKER="$2" TMP="$3"
  mkdir -p "$TMP"
  # A subshell that is part of a condition ignores set -e, so a setup error
  # would go unnoticed.
  set +e
  (
    set -e
    "fixture_${name//-/_}"
  ) >"$TMP/$name.log" 2>&1
  FIXTURE_RC=$?
  set -e
  FIXTURE_LOG=$(<"$TMP/$name.log")
}

# Sets FROM, the text of the check that control `$1` replaces; TO, its
# replacement; and CONTROL_FIXTURES, the fixtures that must catch it.
# shellcheck disable=SC2016 # FROM matches the literal source of the check.
define_control() {
  TO=""
  case "$1" in
    doc-version)
      FROM='[ "$PIN_VERSION" != "$ref_version" ]'
      TO='false'
      CONTROL_FIXTURES="mismatch-doc"
      ;;
    workflow-version)
      FROM='[ -n "$line" ] && [ -n "$ref_version" ] && [ "$version" != "$ref_version" ]'
      TO='false'
      CONTROL_FIXTURES="mismatch-release"
      ;;
    pin-count)
      FROM=$'  esac\n  FAILED=1\n'
      TO=$'  esac\n'
      CONTROL_FIXTURES="missing-doc duplicate-doc"
      ;;
    reference-count)
      FROM=$'  fi\n  FAILED=1\n'
      TO=$'  fi\n'
      CONTROL_FIXTURES="missing-ci duplicate-ci coverage-single-pin coverage-third-pin"
      ;;
    stray-version)
      FROM=$'    FAILED=1\n'
      CONTROL_FIXTURES="prose-doc"
      ;;
    yaml-comments)
      FROM='[ "$syntax" = yaml ]'
      TO='false'
      CONTROL_FIXTURES="commented-ci"
      ;;
    workflow-yaml)
      FROM=' "$WORKFLOW_DIR"/*.yaml'
      CONTROL_FIXTURES="mismatch-yaml"
      ;;
    action-yml)
      FROM='"$ACTION_DIR"/*/action.yml '
      CONTROL_FIXTURES="mismatch-action"
      ;;
    action-yaml)
      FROM=' "$ACTION_DIR"/*/action.yaml'
      CONTROL_FIXTURES="mismatch-yaml"
      ;;
  esac
}

# Prints the start of the output of fixture `$2` when it catches control `$1`.
# mismatch-yaml holds a workflow and an action, so the check still refuses it
# for the file that a discovery control leaves in place.
expected_failure() {
  case "$1:$2" in
    yaml-comments:*)
      echo "$2 unexpectedly failed:"
      echo "error: .github/workflows/ci.yml:11 names cargo-deny with a version outside the 'tool: cargo-deny@<version>' form"
      ;;
    workflow-yaml:*) echo "$2 failed without '.github/workflows/nightly.yaml:5 pins 0.8.6':" ;;
    action-yaml:*) echo "$2 failed without '.github/actions/coverage/action.yaml:5 pins 0.8.5':" ;;
    *:coverage-single-pin) echo "$2 exited 0, expected 1 with exactly:" ;;
    *) echo "$2 unexpectedly passed" ;;
  esac
}

# Runs control `$1` and sets PROBLEM to what went wrong, or to nothing when
# every fixture of the control caught the mutant.
run_control() {
  local dir="$TMP/control-$1" original rest fixture expected
  PROBLEM=""
  define_control "$1"
  original=$(<"$CHECKER")
  rest=${original#*"$FROM"}
  if [ "$rest" = "$original" ] || [[ "$rest" == *"$FROM"* ]]; then
    PROBLEM="the text to replace does not occur exactly once in $SCRIPT_REL"
    return 0
  fi
  mkdir -p "$dir"
  printf '%s\n' "${original%%"$FROM"*}$TO$rest" >"$dir/mutant.sh"
  if ! bash -n "$dir/mutant.sh" 2>"$dir/syntax.log"; then
    PROBLEM="the mutant has a syntax error:"$'\n'"$(<"$dir/syntax.log")"
    return 0
  fi
  for fixture in $CONTROL_FIXTURES; do
    run_fixture "$fixture" "$CHECKER" "$dir/original"
    if [ "$FIXTURE_RC" -ne 0 ]; then
      PROBLEM="$fixture fails against the original check:"$'\n'"$FIXTURE_LOG"
      return 0
    fi
    run_fixture "$fixture" "$dir/mutant.sh" "$dir/mutant"
    expected=$(expected_failure "$1" "$fixture")
    if [ "$FIXTURE_RC" -ne 1 ] || [[ "$FIXTURE_LOG" != "$expected"* ]]; then
      PROBLEM="$fixture exited $FIXTURE_RC against the mutant, expected 1 with:"$'\n'"$expected"$'\n'"output:"$'\n'"$FIXTURE_LOG"
      return 0
    fi
  done
}

run_mutations() {
  local control passed=0 total=0
  for control in $CONTROLS; do
    total=$((total + 1))
    run_control "$control"
    if [ -z "$PROBLEM" ]; then
      passed=$((passed + 1))
    else
      echo "FAILED $control: $PROBLEM" >&2
    fi
  done
  echo "gate tool version mutation controls: $passed of $total passed"
  [ "$passed" -eq "$total" ] || exit 1
}

if [ "$#" -gt 0 ]; then
  run_mutations
else
  for fixture in $(compgen -A function fixture_); do
    "$fixture"
  done
  echo "gate tool version check tests passed"
fi
DONE=1
