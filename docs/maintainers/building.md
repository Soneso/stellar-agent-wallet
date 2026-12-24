# Building and testing

The build and CI recipes below describe the `next` integration checkout.
Use that checkout for contribution checks; `main` can have different toolchain and workflow definitions.

See [Mainnet configurations and scope](../getting-started.md#mainnet-configurations-and-scope)
for build configuration, admitted operations, and exclusions.

This guide is for maintainers and contributors building the `stellar-agent-wallet`
workspace and running the gates that apply to each change. The workspace is a Cargo
workspace of `stellar-agent-*` crates that produces one executable,
`stellar-agent`, from crate `stellar-agent-cli`. It runs the CLI and the MCP
stdio server of the `stellar-agent-mcp` library crate; the release delivers it
under a second name, `stellar-agent-mcp`, as a byte-equal copy. For the crate
layout and dependency layering, see [architecture.md](architecture.md).

## Prerequisites

### Toolchain

The toolchain is pinned in `rust-toolchain.toml`:

```toml
[toolchain]
channel = "1.100.0"
components = ["rustfmt", "clippy"]
profile = "minimal"
```

With `rustup` installed, the first build in the workspace installs Rust 1.100.0
and the `rustfmt` and `clippy` components from `rust-toolchain.toml`.
Local gates and workflow jobs use this same pinned version.

When the `sh.rustup.rs` bootstrap script fails at `mktemp -d`, as it does in a
sandbox that denies the system temporary directory, run the platform
`rustup-init` executable directly. Download it from
`https://static.rust-lang.org/rustup/dist/<target>/rustup-init`. The block below
uses the target `aarch64-apple-darwin`. On Windows the file is `rustup-init.exe`.
`--no-modify-path` leaves the shell startup files alone, so put `$CARGO_HOME/bin`
(default `~/.cargo/bin`) on `PATH` by hand:

```bash
curl --proto '=https' --tlsv1.2 -sSfO https://static.rust-lang.org/rustup/dist/aarch64-apple-darwin/rustup-init
chmod +x rustup-init
./rustup-init -y --no-modify-path --profile minimal --default-toolchain 1.100.0 \
  --component rustfmt --component clippy
export PATH="${CARGO_HOME:-$HOME/.cargo}/bin:$PATH"
```

The minimal profile avoids installing `rust-docs` on a fresh toolchain.
It does not remove components from an existing installation.
The workspace targets Rust edition 2024.

### Gate tools

The gate suite uses four auxiliary Cargo subcommands. Install them with:

```bash
cargo install --locked cargo-llvm-cov --version 0.8.7
cargo install --locked cargo-machete --version 0.9.2
cargo install --locked cargo-deny --version 0.19.9
cargo install --locked cargo-nextest --version 0.9.152
```

`cargo-llvm-cov` uses the reference pins in `.github/workflows/coverage.yml`,
one for each coverage measurement job.
`cargo-machete`, `cargo-deny`, and `cargo-nextest` use the reference pins in
`.github/workflows/ci.yml`. Both test matrices pin `cargo-nextest` at the same
version, and both coverage measurement jobs install it at that version too. The `Install surface` workflow checks this guide
against those pins with `.github/scripts/check-gate-tool-versions.sh`.

`cargo-llvm-cov` also needs the `llvm-tools-preview` rustup component:

```bash
rustup component add llvm-tools-preview
```

## Building

The `mainnet-write` Cargo feature decides whether the `Mainnet` marker has
values and whether the build admits writes on the real mainnet. Build reporting
and protected testnet support are in both builds. `stellar-agent-cli` and
`stellar-agent-mcp` enable it by default; the other library crates leave it
off. The `stellar-agent` executable reports its state as
`STELLAR_AGENT_BUILD_MAINNET_WRITE=off` or `=on` on the second line of
`--version` and `-V` output, under either name.

Build the whole workspace:

```bash
cargo build
```

`cargo build` builds `stellar-agent` with `mainnet-write` on;
`cargo build --no-default-features` builds it with the feature off. To run the
server under its second name, copy the executable:
`cp target/debug/stellar-agent target/debug/stellar-agent-mcp`.

For maintainer release validation:

```bash
cargo build --release
```

A release build without `--all-targets` surfaces dead code that a test-targets
build can mask.

MCP integration tests start the CLI executable as a server child.
Build both packages with the feature flags used by the test invocation:

```bash
cargo test -p stellar-agent-cli -p stellar-agent-mcp --no-run
```

### Platform note: `windows-identity`

`stellar-agent-windows-identity` reads the process-token user SID to bind approval
attestations to the OS user. Its Win32 FFI dependency (`windows-sys`) is gated under
`[target.'cfg(target_os = "windows")'.dependencies]`, and `stellar-agent-core`
depends on the crate only under the same `cfg(target_os = "windows")` gate. On
macOS and Linux the crate exposes its error types without wrapper functions or
Win32 dependencies, so nothing extra is required to build the workspace off Windows.

## Disk use

The dev profile gives workspace members line tables, including members built
as dependencies. Non-workspace dependencies receive no debuginfo. Workspace
variable and type inspection and non-workspace dependency source-line debugging
are unavailable. The test profile inherits these debug settings and prevents
new incremental caches. Existing incremental caches remain until cleaned.
Repeated test compilation can take longer without incremental caches.

Dev-profile build and check loops remain incremental unless configuration or
environment overrides them. Debug assertions stay enabled. Panic behavior,
optimization levels, and release profiles retain their defaults.
Distinct feature and profile builds can retain multiple artifact variants.

The CI `test` and `feature-on-test` shards and the three Windows jobs set
`CARGO_PROFILE_TEST_DEBUG: "0"` for the whole job, so their test builds also
drop the workspace line tables. That setting changes no optimization,
assertion, or other profile setting, and no step overrides it.

For full debugging, remove conflicting profile or debug overrides and append
these options to the selected offline test command:

```sh
--config 'profile.dev.debug=true' --config 'profile.dev.package."*".debug=true'
```

### Measurements

Each run starts with an empty target directory. Paired runs use the same
machine, toolchain, build jobs, Cargo configuration, environment overrides,
and download-cache conditions. Pause housekeeping throughout the measurements.
Use isolated committed snapshots for baseline and current runs.
Keep the toolchain fixed between paired runs.

Record the OS, architecture, exact Rust, Cargo, and gate-tool versions, commit,
lockfile hash, commands, package and feature selection, elapsed time, and every
gate exit status. Keep Cargo-home, rustup, and interop storage separate.

Sample target size before execution, every 30 seconds, and immediately after
completion. The maximum is the 30-second sampled peak. Ratios divide current
sizes by baseline sizes. Failed or unavailable runs do not establish comparable
savings.

The tables in this section record runs on one Mac with macOS 26.6.2 on arm64.
The toolchain was `rustc 1.99.0 (b940084d7 2026-09-28)` with Cargo 1.99.0, and
the gate tools were cargo-llvm-cov 0.8.7, cargo-machete 0.9.2, cargo-deny
0.19.9, shellcheck 0.11.0, actionlint 1.7.12, and Node.js v24.5.0. Every run
used the default number of build jobs, left `CARGO_INCREMENTAL` unset, and
started with a fresh target directory. A `du -sk` sample of the target
directory ran every 30 seconds, and housekeeping stayed paused. The Interop row
measures the checkout's `interop/` tree with `du -sk`, separately from the
target directory. The baseline is main at commit `38dabdd`. The current runs
use the same tree with the Cargo profile settings, rustup profile, and
preflight gate selection in this guide applied. Both trees have the same
lockfile, whose SHA-256 hash starts with `6a0d7f74eb27`. The consolidated tree
is main at commit `cb19fad`. Every crate's offline integration tests build as
one or two targets. The unpublished member
`stellar-agent-smart-account-acceptance` holds the smart-account crate's heavy
live suites. This tree's lockfile SHA-256 hash starts with `b8a2c7338f40`,
which differs from the earlier runs' lockfile. The consolidated runs used the
same Mac, toolchain, tool versions, jobs, and sampling on 2026-10-10, with
housekeeping paused. The consolidated CLI run reported
`8 gates run, 0 failed, 0 unavailable`, using the same eight gates as the
earlier CLI runs. The consolidated full-suite run reported
`34 gates run, 0 failed, 5 unavailable`. Both earlier full-suite runs reported
`33 gates run, 0 failed, 5 unavailable`. The five unavailable gates were the
same Python checks that need PyYAML and build nothing: `workflow-invariants` and
the `test-check-workflow-invariants.py`, `test-sync-labels.py`,
`test-take-workflow.py`, and `test-triage-workflow.py` self-tests.
These figures record the runs at the named commits. Eight gates of the current
`--full` registry need PyYAML; `--full --list` names the set.
The docs-only run selected no Cargo gate, so its target directory stayed empty. The
earlier coverage-alone run shared the machine with three unrelated builds, so
its elapsed time is not comparable. The consolidated coverage-alone run executed
only the coverage command and had the machine to itself, so its elapsed time
stands on its own. In every run, the 30-second sampled peak equals
the retained size because no gate removed build output while the run executed.

| Run | Retained KiB | 30-second sampled peak KiB | Retained ratio | Peak ratio | Elapsed seconds |
| --- | --- | --- | --- | --- | --- |
| Docs-only, current | 0 | 0 | Not paired | Not paired | 316 |
| CLI, baseline | 8,803,364 | 8,803,364 | Not applicable | Not applicable | 737 |
| CLI, current | 3,756,896 | 3,756,896 | 0.43 | 0.43 | 400 |
| Full suite, baseline | 41,384,108 | 41,384,108 | Not applicable | Not applicable | 3,410 |
| Full suite, current | 21,188,348 | 21,188,348 | 0.51 | 0.51 | 2,361 |
| Coverage alone, current | 9,363,136 | 9,363,136 | Not paired | Not paired | 1,953 |
| CLI, consolidated | 3,579,640 | 3,579,640 | 0.41 | 0.41 | 164 |
| Full suite, consolidated | 13,344,220 | 13,344,220 | 0.32 | 0.32 | 1,506 |
| Coverage alone, consolidated | 5,456,988 | 5,456,988 | Not paired | Not paired | 404 |

Measure each existing path with `du -sk`; record absent paths as zero.
Subdirectories are breakdowns, not additive totals. Paths below are relative
to the effective target directory.

| Run | debug/deps KiB | debug/incremental KiB | debug/build KiB | doc KiB | llvm-cov-target KiB |
| --- | --- | --- | --- | --- | --- |
| Docs-only, current | 0 | 0 | 0 | 0 | 0 |
| CLI, baseline | 5,250,728 | 3,922,276 | 240,988 | 200,852 | 0 |
| CLI, current | 2,703,700 | 791,076 | 143,072 | 53,396 | 0 |
| Full suite, baseline | 16,986,688 | 10,229,008 | 259,104 | 200,852 | 17,567,904 |
| Full suite, current | 9,511,672 | 1,938,852 | 148,388 | 200,852 | 9,131,900 |
| Coverage alone, current | 0 | 0 | 0 | 0 | 9,274,808 |
| CLI, consolidated | 2,545,064 | 773,284 | 143,072 | 53,432 | 0 |
| Full suite, consolidated | 5,630,160 | 1,761,092 | 143,984 | 201,436 | 5,364,396 |
| Coverage alone, consolidated | 0 | 0 | 0 | 0 | 5,368,656 |

| Separate storage | KiB |
| --- | --- |
| Cargo-home | 1,879,332 |
| Rustup | 4,174,448 |
| Interop | 217,188 |

Docs-only and CLI runs use `bash .github/scripts/preflight.sh --base HEAD`
after verifying the selection with `--list`. Add a temporary probe to
`README.md` for docs-only runs or `crates/stellar-agent-cli/Cargo.toml` for CLI
runs, then remove it afterward. The full suite uses
`bash .github/scripts/preflight.sh --full`, including coverage and its floor
check. Coverage alone uses the command in [Coverage](#coverage).

### Cleanup

Cleanup is opt-in. Run it only after builds, tests, and debugging sessions
using the affected target directory finish.

`cargo clean` removes the effective target directory, including shared
artifacts when `CARGO_TARGET_DIR` is set. `cargo clean --doc` removes generated
documentation selectively. Removing the effective target's `debug/incremental`
directory discards incremental caches. Both selective cleanup operations cause
later rebuilding.

Compatible worktrees may share `CARGO_TARGET_DIR`. Coordinate Cargo runs and
cleanup across every user of that directory. Cargo downloads, rustup
toolchains, and other storage remain outside this cleanup. Coverage uses a
separate `llvm-cov-target` subtree.

## Gate suite

Start local verification with `bash .github/scripts/preflight.sh` and run the
issue-specific acceptance commands. `bash .github/scripts/preflight.sh --full`
runs the complete local registry, including coverage, except the two doctest rows.
`bash .github/scripts/preflight.sh --quick` runs ten workspace checks without
resolving a merge base or selecting changed paths.
`--no-suites` keeps every other selected gate, runs the doctests in place of the
test suites, and skips the Friendbot unit tests and coverage; CI runs the suites.

CI classifies changes as documentation-only, no Rust input, or full.
The `ci-result` check validates the required results for each class.
Opening, pushing to, or reopening a pull request evaluates coverage.
The Coverage workflow emits the `coverage` result on every triggered event on both branches.
Branch protection requires `coverage` on `main` only; on `next` it requires
`ci-result (next)`, `changelog`, `install surface`, and `vendored-wasm`.
An unlabeled pull request into `next` defers measurement to the push after merge.
Deferral requires successful classification and both measurement jobs skipped.
The `coverage` label requires both measurements and floors, including for docs-only pull requests.
Adding or removing a label takes effect on the next push or reopen.
Editing or labeling a pull request starts no Coverage run.
Pull requests into `main` always require both floors.
Pushes to `main`, schedules, and `workflow_dispatch` measure as well.
Pushes to `next` measure unless classification proves the change is docs-only.
Live acceptance uses its separate workflow. A pull request or unforced push into `next` that changes only documentation,
as `.github/scripts/classify-docs-only.py` decides, skips the `ci.yml` build
and test jobs and runs `docs-tests`: the tests that `.github/docs-tests.tsv`
lists, which `.github/scripts/check-docs-reads.py` keeps complete.
The classifier accepts `docs/**/*.md`, root `*.md`, `changelog.d/*.md`,
`skills/stellar-agent-wallet/**/*.md`, and exactly `.github/PULL_REQUEST_TEMPLATE.md`.
No other `.github/` path qualifies as documentation-only. The read checker covers the first four
path patterns; the template exception applies only to classification.
The check counts as a documentation read an `include_str!` or `include_bytes!`
of a documentation path, in an attribute too, and a crate-level inner
`#![doc = include_str!(..)]`.
It also counts a string literal in test code or in a build script that names a
documentation path or directory: whole, as a slash-free directory such as
`"docs"`, as a prefix before a placeholder or wildcard such as
`"../../docs/{name}.md"`, or after one, such as `"{}/../../docs/guide.md"` or
`"{}/../../README.md"`.
An include or a build-script literal outside test code fails, and only the
crate-level doc include takes a `doc` row.
The check does not see a test that walks the repository root, a helper in
another package that holds the documentation path, an include whose file name
arrives as a macro argument, a proc macro that reads a documentation file, or
an embedding crate that takes a directory. Register those tests with an immediately preceding
`# manual: <nonempty reason>` comment. Review the declaration against the source and verify the exact target and test with Cargo listing.
Each declaration covers one following row. Empty, orphaned, and ambiguous declarations fail.
Every other row must name a scanned read. Duplicate rows fail with their TSV line number.
Shared reads accept any one matching target; all legitimate target variants remain valid rows.
Suggested rows are unique in first-seen order; unreachable or untested shared reads name every affected package in sorted order.
The conservative string-literal rule includes the recovery display-hint test.
The unconditional `release-contracts` job runs the documentation-read check and its self-test.
The `docs-tests` job compiles all targets and executes registered tests in both feature states.
The full suite still covers them: every pull request into `main` and push to
`main` runs the full `ci.yml` suite and coverage. A push to `next` skips
coverage measurement only for a proven documentation-only change;
CI still runs the documentation tests and the
`coverage` job passes without measuring. On a pull request into `next`
without the `coverage` label, an uncertain classification defers measurement to
the merge, and a failed classification fails the `coverage` check. On a push to
`next`, either a failed or uncertain classification attempts measurement.
A failed classifier still fails the final `coverage` result because the `changes`
job did not succeed.

For pull requests and unforced pushes into `next`, the classifier also emits `rust_inputs` from the same changed paths.
Documentation paths, every `changelog.d/` path, and `.github/scripts/` paths outside `RUST_INPUT_SCRIPTS` qualify as having no Rust input.
The exceptions name scripts and data consumed by the skipped jobs or crates, plus the classifier, its helpers, and `ci-result.py`.
They include `classify-self-tests.py`, `install-packages.sh`, `check-production-surface.py`, and `check-test-results.py`.
Renames count both paths, and deletions count as changes.
Unknown paths, empty or unreadable diffs, forced pushes, `main`, schedules, and dispatches require Rust jobs.
Documentation-only events also have `rust_inputs=false` and retain their documentation tests.
Otherwise, `rust_inputs=false` skips `fmt`, `clippy`, `doc`, `test`, `test-extra`, `feature-on-clippy`, `feature-on-doc`, `feature-on-test`, `feature-on-test-extra`, `windows-storage`, `windows-libraries`, `windows-console`, `platform-keyring`, and `machete`.
The `docs-tests` job runs unless cancelled when `docs_only=true` or `rust_inputs=false`.
This covers mixed documentation and script changes. Every other job keeps its existing condition.
Outside documentation-only mode, missing or malformed `rust_inputs` runs the fourteen jobs.
The `ci-result` check rejects either classifier output unless it is `true` or `false`.
It also rejects the contradictory pair `DOCS_ONLY=true` and `RUST_INPUTS=true`.
In the no-Rust class, the aggregate requires those fourteen jobs to skip and every other job, including `docs-tests`, to succeed.
Each accepted Rust job skip prints `skipped: ok: no Rust input in this change`.
The workflow invariant check pins the job conditions, the classifier output, and the aggregate environment.
Every CI job whose condition reads a `changes` output must need `changes`.
These CI classes do not change Coverage rules or branch protection.

After retargeting a pull request, push or reopen it so CI and coverage run for
the new base.
For `main`, this runs the full CI set and install surface.
It also produces the required `ci-result (main)` check.

`ci.yml` also runs on `workflow_dispatch`, which takes no inputs. A dispatched
run is a full run. For any event other than a pull request or an unforced push into
`next`, `classify-docs-only.py` prints `docs_only=false`, `rust_inputs=true`, and
`classify-self-tests.py` selects every self-test group. Every job then runs
except `docs-tests`, which runs for either reduced class. A dispatch on `main` or
on a tag also checks the skill archive, as a push to `main` does. Its result
check is `ci-result (<ref name>)`.
The `ci-triggers` rule of `check-workflow-invariants.py` requires this trigger
and refuses every other new event. The release preflight accepts a successful
dispatched run on `main` or on the tag in place of a missing or failed `ci.yml`
push run of the tagged commit; the `release-ci-evidence` rule pins that check.
See [What the release preflight refuses](releasing.md#what-the-release-preflight-refuses).

The `feature-discipline`, `release-contracts`, `workflow-selftests`, and `install-surface` jobs keep
checks unconditional, with the skill archive exception below.
On pull requests into or pushes to `next`,
`classify-self-tests.py` selects self-tests by changed inputs; every other event
and any uncertain diff selects all groups. Missing outputs also run the steps.
The same classifier exposes `deploy_macos` through the `changes` job.
It is `false` only for a proven pull request into `next` with no changed or deleted
deploy input: `scripts/deploy/**`, `.github/workflows/ci.yml`,
`.github/scripts/classify-self-tests.py`, or `.github/scripts/changed_paths.py`.
Every push, pull request into `main`, dispatch, and uncertain diff selects macOS.
Missing or unexpected output also selects macOS.
All groups include `.github/**`, every `Cargo.toml` and `Cargo.lock`, the root
`rust-toolchain.toml`, `Cross.toml`, `deny.toml`, `scripts/**`, and `contracts/**`.
The `scripts` group also includes `.config/nextest.toml` for the workflow
invariant self-test, and any deletion or rename source for CODEOWNERS.
The `rust` group includes `crates/**`, every `build.rs`, and this building guide.
The `docs` group includes every Markdown file, `skills/**`, and `.claude-plugin/**`.
It also declares `crates/stellar-agent-mcp/src/tools/transaction_status.rs` and
`crates/stellar-agent-approval-remote/Cargo.toml` as maintenance documentation inputs. The
`preflight` group includes changelog files, `CONTRIBUTING.md`, this guide,
`skills/**`, the smart-account vendor reference, and the sep7, sep5,
windows-identity, test-support, mpp, and x402 `src/lib.rs` files. Both rename endpoints
count. Outside `--quick`, local preflight selects its self-tests by the changed paths;
`--full` selects all of them.
Local coverage and `cargo deny check` are optional reproductions; preflight
runs `cargo machete` for every Rust change. See the build-gate dimension of the
[review checklist](review-checklist.md#8-build-gates).

CI also checks the skill archive.
CI skips this check for pull requests into and pushes to the `next` integration branch.
The pull request that merges that branch into `main` runs the check.

### Skill source and line endings

The [release procedure](releasing.md#cut-a-release-tag) owns skill archive preparation and validation.
The integration checkout's packaging script refuses skill source containing CR bytes.
Its `.gitattributes` selects LF line endings for `skills/stellar-agent-wallet/` on every platform.
For an existing CRLF checkout, commit or stash changes in that folder first.
Rewrite that folder with LF line endings:

```bash
git -c core.autocrlf=false archive HEAD skills/stellar-agent-wallet/ | tar -xf -
```

### Preflight

`.github/scripts/preflight.sh` runs the local CI checks that apply to the files
a branch changes. It then prints one line per gate in the form the pull request
template asks for.

```bash
bash .github/scripts/preflight.sh
```

- `--base <ref>` compares the branch with its merge base with `<ref>`. The
  default is `upstream/next`, or `origin/next` when `upstream/next` is missing
  or an ancestor of `origin/next`, or `next` when neither exists.
- `--full` runs every gate in the registry, with workspace Cargo commands.
  It includes coverage and its floor check, and leaves out the `doctest` and
  `feature-on:doctest` rows unless you pass `--no-suites`.
- `--quick` runs exactly `docs-style`, `install-surface`, `docs-reads`,
  `changelog`, `feature-discipline`, `fmt`, `clippy`, `rustdoc`,
  `feature-on:clippy`, and `feature-on:doc`, in registry order.
  It keeps workspace commands, ignores changed paths and package narrowing,
  and resolves no merge base. It cannot combine with `--full` or `--base`.
  `--quick --list` prints those ten rows and runs nothing.
- `--no-suites` selects `doctest` and `feature-on:doctest` in place of `test`
  and `feature-on:test`, and neither when no selected package has a library
  target. It never selects
  `test-support-friendbot`, `coverage`, `coverage-floors`,
  `coverage:feature-on`, or `coverage-floors:feature-on`. Every other gate runs
  as without the option. It combines with every other option.
- `--list` prints the selected gates, one `<id><TAB><command>` line each in
  registry order, and runs nothing.

Run it from a Git checkout with bash 3.2 or later, Git, Python 3.11 or later,
and the standard Unix utilities; new Markdown must be tracked for the style
check to read it.

The preflight runs its Python checks with the `python3` first on PATH. macOS
ships an older system `python3`, so a Homebrew or pyenv Python 3.11 or later
has to come first on PATH. The workflow checks also need PyYAML. With that
Python first on PATH, install PyYAML into a virtual environment with the
command that the preflight prints when PyYAML is missing. Git Bash on Windows
gets a command for `.venv/Scripts`; other platforms get this one:

```bash
python3 -m venv .venv && .venv/bin/python -m pip install --require-hashes -r .github/scripts/workflow-check-requirements.txt && export PATH=$PWD/.venv/bin:$PATH
```

Outside `--quick`, the changed set is the union of the paths that differ from the merge base and
the paths that `git status` lists. It includes untracked and deleted files.
Every run except `--quick` includes the four always gates: `docs-style`, `install-surface`,
`gate-tool-versions`, and `docs-reads`. Each path selects the gates of every scope class it
matches:

- A file that the install surface check reads, as its `is_scanned` function
  decides, selects that check's self-test, which injects violations into
  copies of those files. A deleted path counts too.
- Any other docs file adds no gates beyond the four always gates. Directory
  scopes also apply to Markdown files.
- A fragment under `changelog.d/`, the changelog utility, or its test selects
  `changelog` and `self-test:test-changelog.py`.
- Any `.yml` or `.yaml` workflow under `.github/workflows/`, or a file under
  `.github/actions/`, selects `actionlint` and both workflow invariant gates.
  `rust-toolchain.toml` and `.config/nextest.toml` also select both workflow invariant gates;
  `.github/labels.yml` also selects `actionlint`.
- A file under `.github/scripts/` selects the self-test of the script it
  changes, and a changed shell script also selects shellcheck.
  For deleted self-test files, `select_self_tests` selects no rows, and
  `shellcheck-changed` excludes the deleted paths. Other selectors can still select their rows.
  A change to `package-skill.sh` selects `test-preflight.sh`, which exercises it.
- A file under `skills/` or `.claude-plugin/`, including deletion or rename,
  selects source validation with `package-skill.sh --check-source`.
  Archive comparison is selected only by `--full`, which also validates source.
- A file under `crates/`, `tests/`, or `examples/`, or a root `Cargo.toml`,
  `Cargo.lock`, `rust-toolchain.toml`, `rustfmt.toml`, `Cross.toml`, or
  `deny.toml`, selects the Rust gates, `machete` included, as CI runs its
  `machete` job for every change with Rust inputs.
- A file under `interop/` adds no gate of its own, since the interop
  harnesses run under `--full`.

Without `--full` or `--quick`, clippy, rustdoc, and tests select the packages that own the changed Rust
paths, in path order, followed by their direct dependents, sorted by name.
A selection that holds `stellar-agent-mcp` also takes `stellar-agent-cli`,
whose executable the MCP tests start.
Cargo builds the required dependency closures. A dependent names an owner by
`path`, directly or through `workspace = true`, in `[dependencies]`,
`[dev-dependencies]`, `[build-dependencies]`, or any of their target-specific tables.
Renamed dependencies count too. Each selected package appears once; transitive-only
dependents are not added.

Clippy and rustdoc use the same `-p` list as tests, with every declared feature
except `default` and `mainnet-write`. Clippy, rustdoc, and tests pass
`--no-default-features`. Feature-on rows keep the default features and add
`mainnet-write` only when a selected package declares it.
Tests use the offline features that at least one selected package declares:
`test-helpers`, `test-hooks`, `test-loopback`, and `verifier-registry`, in that
order.
The doctest rows list only the selected packages with a library target: a
`[lib]` table, or a `src/lib.rs` when the package does not set `autolib = false`.
They take the offline features, and `mainnet-write` for `feature-on:doctest`,
from those packages alone. A selection without a library target, such as
`stellar-agent-cli` alone, selects no doctest row. Workspace commands keep
`--workspace`, which skips packages without a library as CI does.

A Rust path outside every member selects workspace commands. This includes
root manifests, the lockfile, the toolchain, paths under `tests/`, and deleted
member manifests. Scoped checks provide less workspace-wide assurance, so CI
remains authoritative for the offline workspace suite.

Each gate lists the tools and Python modules it needs. A missing one makes the
gate unavailable: its line names the requirement and an install hint, the later
gates still run, and the run fails. The hints read their versions from the
files that pin them: `actionlint` and `shellcheck` from the Install surface
workflow, `cargo-llvm-cov` from the Coverage workflow, and the other cargo
subcommands and Node from `ci.yml`.

Each gate prints `=== <id>: <command>` before its own output and `RC=<n>` after
it, and a failing gate does not stop the later ones. The run ends with the
table for the pull request description and a summary line:

```text
- `python3 .github/scripts/check-docs-style.py`: exit 0
- `python3 .github/scripts/check-install-surface.py`: exit 0
- `bash .github/scripts/check-gate-tool-versions.sh`: exit 1
- `python3 .github/scripts/check-docs-reads.py`: exit 0
- `actionlint`: unavailable (actionlint: brew install actionlint, or the <version> release archive for your platform (actionlint_<version>_<os>_<arch>.tar.gz))
- `.github/scripts/test-mpp-interop.sh`: not run (--full; needs Node <version> and Corepack)
- `.github/scripts/test-sdk-v17-interop.sh`: not run (--full; needs Node <version> and Corepack)
preflight: 4 gates run, 1 failed, 1 unavailable
```

A gate that ran reads `exit <n>`. The two interop harnesses read `not run`
without `--full`, and so do the coverage floors when the coverage run failed or
was unavailable. The script exits 0 when no gate failed and none was
unavailable, and 1 otherwise. It exits 2 for a usage error, a missing
prerequisite, a base without a merge base, an unreadable workspace manifest,
or, without `--full` or `--quick`, an install surface check that Python cannot load.

The registry, in run order, with what selects each gate. `--full` selects every
gate except `shellcheck-changed`, which needs a changed shell script, and the
two doctest rows, which need `--no-suites`.
`--quick` selects only the ten rows listed above, independently of these triggers.

1. `docs-style`, `install-surface`, `gate-tool-versions`, and `docs-reads`: every run except `--quick`.
   `changelog` and its self-test `test-changelog.py`: a change under
   `changelog.d/` or to `changelog.py`. A change to the self-test also runs
   `changelog`.
2. `actionlint`: a workflow change.
3. `feature-discipline` and its self-test: a change to a manifest, the
   lockfile, a workflow, a composite action, a file under `.github/scripts/`,
   `Cross.toml`, a cargo config path, a build script, a Rust source under
   `crates/`, `tests/`, or `examples/`, or this guide. Preflight runs the checker alone, using cached
   locked dependencies to check the topology, workflow commands, and resolved
   features offline. CI keeps its separate fetch step. The same changes
   select `consolidation`, which runs `check-consolidation.py base` with the
   preflight base. They also select `serial-order`. A change under
   `.github/workflows/`, `.github/actions/`, or `.github/scripts/` also selects the
   self-test `test-check-consolidation.py --mutations` and the normal and
   `--mutations` self-tests of `serial-order`.
   In each test binary, shared serial keys follow `keyring` > `clock` > `default`.
   Every test body naming `ClassicRun` holds `clock`; comments and literals do not count.
   Other named keys retain a consistent order within the binary.
   The checker also requires `mint_tests.rs` and both named mint tests, each holding `clock`.
4. Three self-tests, each on a change to itself or to a file in its list:
   - `test-check-binary-marker.sh`: `check-binary-marker.sh`
   - `test-release-checks.sh`: `check-binary-marker.sh`,
     `check-packaged-markers.sh`, `release/verify-*.sh`, `release/check-host.sh`,
     or `release/sodium.sh`. It also tests `derive-alias.sh`; a change to
     that script selects it only under `--full`.
   - `test-check-provenance.py`: `check-provenance.py` or a provenance fixture
5. `workflow-invariants`: a change to `rust-toolchain.toml` or `.config/nextest.toml`,
   any `.yml` or `.yaml` file under `.github/workflows/`, or any file under
   `.github/actions/`. A file under `.github/scripts/` also selects this gate
   when a workflow in `preflight.sh`'s `INVARIANT_WORKFLOWS` list or a file under
   `.github/actions/` names it.
   The workflow list includes `changelog`, so changes to `changelog.py` and
   `test-changelog.py` select both invariant gates.
   `triage.yml` handles item events; `triage-review.yml` starts `triage-sweep.yml`
   after a submitted review, with a schedule as the fallback; an approving review
   leaves the labels alone.
6. The other self-tests, in registry order. Each runs when the file it tests
   changes, or when the self-test itself changes and still exists:
   - `test-check-coverage.py`: `check-coverage.py`
   - `test-check-crates-exist.sh`: `check-crates-exist.sh`
   - `test-install-packages.py`: `install-packages.sh`, or any workflow that calls it
   - `test-check-production-surface.py`: `check-production-surface.py`
   - `test-check-test-results.py` and its separate `--mutations` row:
     `check-test-results.py`, `ci.yml`, or `release-rehearsal.yml`
   - `test-check-docs-reads.py`: `check-docs-reads.py` or `docs_paths.py`
   - `test-maintenance-docs.py`: `README.md`, this guide, `docs/mcp.md`, the skill's
     `troubleshooting.md` and `mcp-tools.md`, and `CHANGELOG.md`.
     Its inputs also include MCP's `transaction_status.rs` and approval-remote's `Cargo.toml`.
   - `test-check-docs-style.py` and its separate `--mutations` row:
     `check-docs-style.py`
   - `test-check-gate-tool-versions.sh`: `check-gate-tool-versions.sh`
   - `test-check-install-surface.py` and its separate `--mutations` row:
     `check-install-surface.py`. Changes to other files that check reads select
     only the main self-test.
   - `test-check-no-direct-sasignersetbaselined-emit.sh`:
     `check-no-direct-sasignersetbaselined-emit.sh`
   - `test-check-proof-matrix.py`: `check-proof-matrix.py`
   - `test-check-ref-on-main.sh`: `check-ref-on-main.sh`
   - `test-check-run-evidence.py`: `check-run-evidence.py`
   - `test-check-workflow-invariants.py`: `check-workflow-invariants.py`,
     `rust-toolchain.toml`, `.config/nextest.toml`, or any other change that
     selects `workflow-invariants`, because the self-test
     runs that check on copies of the same files
   - `test-classify-docs-only.py`: `classify-docs-only.py`, `changed_paths.py`, or
     `docs_paths.py`
   - `test-classify-self-tests.py`: `classify-self-tests.py` or `changed_paths.py`
   - `test-ci-result.py` and its separate `--mutations` row: `ci-result.py`
   - `test-compare-crate-sums.py`: `compare-crate-sums.py`
   - `test-preflight.sh`: `preflight.sh` or `package-skill.sh`
   - `test-publish-crates-check.sh`: `publish-crates.sh`
   - `test-publish-crates-verify.sh`: `publish-crates.sh`
   - `test-publish-release-evidence.py`: `.github/workflows/publish.yml`,
     `check-provenance.py`, `fixtures/SHA256SUMS`, or the provenance fixture
     in `fixtures/`. Its registry row requires `jq`; CI and preflight each run
     it in its own step.
   - `test-rebuild-vendored-wasm.sh` and its separate `--mutations` row:
     `rebuild-vendored-wasm.sh`
   - `test-run-testnet-acceptance.sh`: `run-testnet-acceptance.sh` or
     `check-payment-evidence.py`
   - `test-sync-labels.py`: `sync-labels.py`, `.github/labels.yml`, or
     `.github/workflows/labels.yml`
   - `test-shell-exit-sentinels.py`: the eight cleanup targets in its `TARGETS` table,
     or `test-rebuild-vendored-wasm.sh`. Deleted self-tests select no sentinel row.
     The vendored-wasm self-test runs this probe once per parent invocation with its selected Bash,
     including Bash 3.2 in the portability job.
   - `test-take-workflow.py` and its separate `--mutations` row:
     `.github/workflows/take.yml` or the existing self-test. Both rows require PyYAML and `jq`.
   - `test-triage-workflow.py`: `.github/workflows/triage.yml` for item events,
     `.github/workflows/triage-review.yml` for submitted reviews, and
     `.github/workflows/triage-sweep.yml` for the sweep that follows each review,
     with a schedule as the fallback
   - `test-validate-unsigned-archive.py`: `validate-unsigned-archive.py`
   - `test-welcome-workflow.py` and its separate `--mutations` row:
     `.github/workflows/welcome.yml` or the self-test itself while that file exists
7. `shellcheck-preflight`: a change to `preflight.sh` or `test-preflight.sh`.
8. `shellcheck-changed`: any other changed shell script under
   `.github/scripts/` or `.github/actions/` that still exists, under `--full`
   too.
   `deploy-shellcheck` and `deploy-harness`: a change under `scripts/deploy/`.
9. `skill-source`: a change under `skills/` or `.claude-plugin/`, including deletion or rename.
   This local gate first requires the skill source directory, then validates symlinks,
   platform junk, CR bytes, and relative links without archive tools or staging.
   `package-skill`: archive comparison, selected only by `--full`.
   The CI archive step checks the release pull request into `main` and skips `next`.
10. `vendored-tree-check`: a change under `crates/stellar-agent-smart-account/`
    or `contracts/`, or to `rebuild-vendored-wasm.sh`.
11. `publish-check` and `baseline-gate`: `--full` only.
12. `fmt`, `clippy`, `rustdoc`, and `test`: a Rust change. `doctest`: in
    place of `test` with `--no-suites`. `proof-matrix`: a
    change under a crate's `src/` or `tests/`, or to `proof-matrix.toml` or
    `check-proof-matrix.py`.
13. `feature-on:clippy`, `feature-on:doc`, `feature-on:test`, and
    `feature-on:network`: a Rust change. `feature-on:doctest`: in place of
    `feature-on:test` with `--no-suites`. `feature-on:network` checks the
    forwarding of the network crate without the CLI or MCP feature
    unification. `proof-matrix:feature-on`: the changes that select
    `proof-matrix`.
14. `release-shape`: `--full` only. It needs libudev on Linux; see
    [Feature discipline and release markers](#feature-discipline-and-release-markers).
15. `test-support-friendbot`: a Rust change whose test packages include
    `stellar-agent-test-support`, or that selects the workspace command,
    without `--no-suites`.
16. `production-surface`: a change to `check-production-surface.py`, or a Rust
    change whose planned packages include `stellar-agent-core` or
    `stellar-agent-smart-account`, including workspace selections. It needs Cargo
    and libudev on Linux and runs in full mode.
17. `machete`: a Rust change. `deny`, `coverage`, `coverage-floors`,
    `coverage:feature-on`, and `coverage-floors:feature-on`: `--full` only,
    and the four coverage rows never with `--no-suites`. Each floor check
    requires its own successful measurement in the current run.
18. `inbox-js` and `mainnet-presence-js`: a change under
    `crates/stellar-agent-approval-ui/src/web/` or
    `crates/stellar-agent-approval-ui/src/operator_enroll/web/`. `inbox-js`
    also runs on a change under `crates/stellar-agent-webauthn-bridge/src/web/`
    or `crates/stellar-agent-approval-remote/src/web/`, including deletions.
    Those two paths do not select `mainnet-presence-js`.
19. `interop:mpp` and `interop:sdk-v17`: `--full` only.

`test-preflight.sh` exercises the source and archive modes of `package-skill.sh`.
`release-preflight-version-check.sh` and `run-docs-tests.py` have no self-test.
The preflight runs the workflow checks with `python3`, which needs PyYAML importable, for example from
the `.venv` virtual environment of the PyYAML install command.

The preflight does not carry these CI checks: the `windows-storage`,
`windows-libraries`, `windows-console`, and
`platform-keyring` jobs, the `stellar-agent-test-support` feature matrix of the
`test-extra` job, the setup steps, the disk reports of the coverage jobs, and the virtual environment of the workflow checks.
The nextest shards run in CI. Both local test rows run unsharded Cargo
commands, which include doctests and need no nextest. The `doctest` and
`feature-on:doctest` rows mirror the separate doctest steps of CI and run only
with `--no-suites`.
Both coverage rows run instrumented nextest and need `cargo-nextest`; without
it they are unavailable and neither floor runs.
It also omits the integration changelog guard of `changelog.yml`, which
protects `CHANGELOG.md`, existing unreleased fragments, and the fragment README.
Other omissions include the
measurement and cancellation checks of the `coverage` job, and the Python 3.11
repeat of the Python self-tests, or the CI self-test selector step. Nor does it carry the
rebuild of the `vendored-wasm` workflow: its two stellar-cli build jobs, its
`macos-portability`, `rebuild`, and `vendored-wasm` jobs, and the rebuild
decision of its `check` job.

Each registry entry names the workflow, job, and step of the CI step it
mirrors, and the self-test checks those names against the workflows. Every
step of a cited job that runs a command needs a registry entry or an entry in
the not-carried list of `.github/scripts/test-preflight.sh`. A new, removed,
or renamed step fails the self-test with the workflow, job, and step. The
check reads step names, not commands, so a changed CI command needs the same
change in the registry by hand.
Package-scoped tests use the offline features the selected packages declare.

### Full suite

`bash .github/scripts/preflight.sh --full` runs the complete local registry
except the two doctest rows. The commands below reproduce its workspace Rust checks individually.
Coverage and deny remain optional local reproductions.

#### Format

```bash
cargo fmt --all -- --check
```

Run `cargo fmt --all` to format Rust sources.

#### Lint

```bash
# operator-enroll-browser-acceptance covers browser acceptance tests of the approval pages.
FEATURES_EXCEPT_MAINNET_WRITE=deploy-cli,operator-enroll-browser-acceptance,live-platform-keyring,test-helpers,test-hooks,test-loopback,testnet-acceptance,testnet-helpers,testnet-integration,verifier-registry,wiremock-helpers
cargo clippy --workspace --all-targets --no-default-features --features "$FEATURES_EXCEPT_MAINNET_WRITE" -- -D warnings
cargo clippy --workspace --all-targets --features "mainnet-write,$FEATURES_EXCEPT_MAINNET_WRITE" -- -D warnings
```

Warnings are denied. The workspace lints (declared in the root `Cargo.toml`)
already deny `unsafe_code`, `missing_docs`, the full clippy `all` group, and the
restriction lints `unwrap_used`, `expect_used`, `panic`, `print_stdout`,
`print_stderr`, and `dbg_macro`, among others.

#### Rustdoc

```bash
RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps --no-default-features --features "$FEATURES_EXCEPT_MAINNET_WRITE"
RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps --features "mainnet-write,$FEATURES_EXCEPT_MAINNET_WRITE"
```

Rustdoc warnings are denied.

#### Test

```bash
cargo test --workspace --no-default-features --features test-helpers,test-hooks,test-loopback,verifier-registry
cargo test --workspace --features mainnet-write,test-helpers,test-hooks,test-loopback,verifier-registry
cargo check -p stellar-agent-network --features mainnet-write
```

This runs the offline unit, integration, and doc-tests. Live acceptance uses
its separate workflow and feature selections; see [Test tiers](#test-tiers).

The `test` and `feature-on-test` jobs each partition the workspace into three
nextest shards, with matrix fail-fast disabled. The offline shards disable
default features; the feature-on shards enable `mainnet-write`.
`test-extra` runs offline doctests, the feature-off proof matrix, Friendbot
unit tests, the protected testnet payment proof, the production test-helper boundary proof, and the
test-support feature sets. `feature-on-test-extra` runs feature-on doctests,
the isolated network check, and the feature-on proof matrix.
Each proof matrix requires nonempty row, claim, and cell arrays and at least
one applicable claim/row pair for the requested configuration. Excluded and
delivery arrays may be absent or empty. Pending and not-applicable cells remain legal.
An empty reference set needs an explicit listing file or workspace listing;
otherwise validation fails before Cargo can select an unrestricted workspace.

The offline shards and `test-extra` share the `test` cache that `docs-tests`
restores. Only offline shard 1 saves it, on pushes; `test-extra` only restores.
All feature-on build jobs share the `feature-on` cache. Only feature-on shard 1
saves it, on pushes; the feature-on clippy, rustdoc, and extra jobs only restore.
Release-shape uses its own `release-shape` prefix and shared key. Pull requests
restore it; only pushes to `next` save it. Release and rehearsal remain cache-free.
Plan for roughly 2 GiB per retained release-shape key, including release and debug artifacts.
This is an unmeasured allowance, not a limit. Additional keys consume repository
capacity and can evict `test` and `feature-on` caches. Record the first archive
and target sizes, total occupancy, configured budget, and restore/save behavior.

Reproduce shard 1 locally in either feature state (use 2 or 3 for the other shards):

```bash
cargo nextest run --workspace --no-default-features --features test-helpers,test-hooks,test-loopback,verifier-registry --partition count:1/3 --profile ci
cargo nextest run --workspace --features mainnet-write,test-helpers,test-hooks,test-loopback,verifier-registry --partition count:1/3 --profile ci
```

The CI profile disables fail-fast and retries. The job timeout is the only
timeout. The empty `test-groups` table retains the comment explaining how tests
that share a file path or port join a group with `max-threads = 1`.
The local preflight's test rows run the unsharded Cargo commands above and need
no nextest; its coverage rows need it. With `--no-suites`, it runs only the
doctests of those commands.

#### Coverage

```bash
cargo llvm-cov nextest --profile ci --workspace --no-default-features --features test-helpers,test-hooks,test-loopback,verifier-registry --json --summary-only --output-path cov-feature-off.json
python3 .github/scripts/check-coverage.py cov-feature-off.json --configuration feature-off
cargo llvm-cov nextest --profile ci --workspace --features mainnet-write,test-helpers,test-hooks,test-loopback,verifier-registry --json --summary-only --output-path cov-feature-on.json
python3 .github/scripts/check-coverage.py cov-feature-on.json --configuration feature-on
```

Each measurement runs instrumented nextest over the whole workspace selection,
unpartitioned, under the CI profile of `.config/nextest.toml`: no fail-fast, no
retries, and no test groups. Nextest runs each test in its own process. The
measurement passes no `--doctests` flag, so doctests stay unmeasured. The
report is a summary export: each file entry keeps its `filename` and its
`summary` counts, which hold the line covered and count values the floors read,
and drops the detailed segment, function, and branch arrays.
Local measurement needs `cargo-llvm-cov`, its `llvm-tools-preview` component,
and `cargo-nextest` from [Gate tools](#gate-tools).

Coverage enforces the per-crate floors in `.github/scripts/check-coverage.py`.
The default floor is 85% offline line coverage. Explicit lower floors cover
crates whose remaining lines require live network or on-chain tests.
Those paths run in the separate `testnet-acceptance` and `testnet-integration`
suites.

The floors form a regression ratchet, set a few points below each crate's
current offline coverage. The aspirational target for new code is 90% per
crate. Coverage measures feature-off and feature-on independently. Two
parallel report-only checks, `coverage (feature-off)` and
`coverage (feature-on)`, each write one report. The `coverage` check, required on `main`,
checks both job results and, when measurement is required, enforces both floors
on the reports of the same run. Each measuring run resets its instrumentation
data, writes a separate report and uses the selected configuration's floors.
Live tiers that attempt RPC and
Friendbot access remain disabled.

CI runs the `coverage` job on every triggered event.
All Coverage jobs have constant names.
An unlabeled pull request into `next` defers measurement to its push after merge.
The `coverage` label requires both measurements and floors, including docs-only changes.
A skipped run requires successful classification and both measuring jobs
skipped.
Only a measured run checks out source, downloads reports and enforces floors.
Pushes to `main` always measure.
Pushes to `next` skip measurement only for proven docs-only changes.
Those docs-only pushes pass `coverage` without measuring.
Measuring pushes seed the coverage caches.
The gate also runs weekly on main and on demand through `workflow_dispatch`.
A failed, canceled, or unexpectedly skipped measurement fails `coverage`.
A known red coverage floor on a push to `next` stops further merges into `next`.
The corrective fix may merge to restore the floors.
Ordinary integration resumes when that fix's push coverage is green.
Merges need not wait for every pending coverage push; the stop applies when a failure is known.
The pull request into `main` still requires both coverage floors.
Local reproduction is optional.

Opening, pushing to, or reopening a pull request evaluates coverage.
The `coverage` label takes effect on the next push or reopen.
After retargeting a pull request, push or reopen it so CI and coverage run for
the new base.
Editing or labeling a pull request starts no Coverage run.
Removing a label starts no Coverage run.
Pull request runs cancel their predecessors.
Push, schedule, and dispatch runs each have their own group.

Each report artifact carries the run attempt in its name, so a measuring
`coverage` run reads only the reports of its own attempt. When measurement is
required, a rerun of the gate alone or of one measurement job finds no report of
its attempt and fails. After a failed
download, a maintainer reruns all jobs.

Rust caches in `ci.yml` and `coverage.yml` save on push runs only. A pull
request restores matching entries from its base branch and the default branch,
subject to eviction.
Each coverage measurement job has exactly one rust-cache step, with the
`coverage` prefix and the push-only save, and no `shared-key` or `key` input.
The action adds the job ID to the key, so each feature state has one cache
writer per branch and run. Pull requests restore only. Static ownership does
not rule out same-key reservations by concurrent runs, and a missing cache
never fails a measurement.

Each coverage measurement job frees the directories of the test shards'
cleanup in its `Free disk space` step and prints the free space before and
after. After the measurement, also when it fails, a disk report step prints
the free space and the count and total size of the raw `*.profraw` profiles
under `target/`.

#### Unused dependencies

```bash
cargo machete
```

Fails on any declared-but-unused dependency.

#### License and advisory check

```bash
cargo deny check
```

See [Licenses](#licenses) for the allow-list posture.

### Install surface

```bash
python3 .github/scripts/check-install-surface.py
python3 .github/scripts/test-check-install-surface.py
python3 .github/scripts/test-check-install-surface.py --mutations
python3 .github/scripts/check-docs-style.py
python3 .github/scripts/test-check-docs-style.py
python3 .github/scripts/test-check-docs-style.py --mutations
bash .github/scripts/check-gate-tool-versions.sh
bash .github/scripts/test-check-gate-tool-versions.sh
actionlint
```

The install surface check covers the documented install commands, version
pins, and secret-seed procedures, the binstall metadata of the CLI crate, and
the library-only shape of the MCP crate, which names no executable target and
no binstall table and is never an install target; its header defines each
rule. Its self-test runs the check on copies of the tree, with one violation
injected per case. It also runs 9 mutation controls. Each control changes one
refusal in a temporary checker copy and requires its pinning case to fail. The
docs style self-test also runs 15 mutation controls. Each control changes one
rule regex or checker guard in a temporary checker copy and requires its
pinning case to fail. The docs style check applies the writing rules of
CONTRIBUTING.md to the tracked Markdown files; its header defines each rule
and the baseline. The Python scripts need Python 3.11 or later.

The install surface control names, and `all` for every control, are the values
accepted by `--mutations <control>`. For every row, the pinning case passes on
the original checker and must break on the mutant:

| Control | Pinning case | Mutation in the checker copy | Expected break |
| --- | --- | --- | --- |
| `library-package` | rule 1: install of the MCP package | Disable the library-package refusal | Checker reports no violation |
| `install-locked` | rule 1: unlocked install | Disable the cargo install lock requirement | Checker reports no violation |
| `binstall-locked` | rule 1: unlocked binstall | Disable the binstall lock requirement | Checker reports no violation |
| `binstall-strategies` | rule 1: binstall without --disable-strategies | Disable the required-strategies check | Checker reports no violation |
| `build-locked` | rule 1: clone block cargo build without --locked | Disable the cargo build lock requirement | Checker reports no violation |
| `version-pins` | rule 2: doc pin differs | Omit `check_rule_2` | Checker reports no violation |
| `seed-literals` | rule 3: quoted export | Omit `check_rule_3` | Checker reports no violation |
| `seed-unset` | rule 3b: missing unset | Omit `check_rule_3b` | Checker reports no violation |
| `package-metadata` | rule 4: changed pkg-url | Omit `check_rule_4` | Checker reports no violation |

The docs style control names, and `all` for every control, are the values
accepted by `--mutations <control>`. For every row, the pinning case passes on
the original checker and must break on the mutant:

| Control | Pinning case | Mutation in the checker copy | Expected break |
| --- | --- | --- | --- |
| `em-dash` | em dash | Rule regex replaced with a never matching pattern | Checker reports no violation |
| `en-dash` | joined en dash | Rule regex replaced with a never matching pattern | Checker reports no violation |
| `curly-quotes` | left single quote | Rule regex replaced with a never matching pattern | Checker reports no violation |
| `filler` | lowercase filler | Rule regex replaced with a never matching pattern | Checker reports no violation |
| `emoji` | face emoji | Rule regex replaced with a never matching pattern | Checker reports no violation |
| `british-initialis` | initialization stem | Rule regex replaced with a never matching pattern | Checker reports no violation |
| `british-serialis` | serialization stem | Rule regex replaced with a never matching pattern | Checker reports no violation |
| `british-recognis` | recognition stem | Rule regex replaced with a never matching pattern | Checker reports no violation |
| `british-authoris` | authorization stem | Rule regex replaced with a never matching pattern | Checker reports no violation |
| `british-behaviour` | behavior stem | Rule regex replaced with a never matching pattern | Checker reports no violation |
| `british-licence` | license noun | Rule regex replaced with a never matching pattern | Checker reports no violation |
| `inline-mask` | inline span | Remove inline masking from the prose masker | All 11 rules reported inside one code span |
| `link-mask` | link license destination | Remove link masking from the prose masker | `british-licence` reported in a link destination |
| `allowance-boundary` | em-dash equals allowance | Change `count > allowed` to `count >= allowed` | One hit reported against an allowance of one |
| `duplicate-key` | duplicate path | Remove the duplicate baseline key guard | Duplicate JSON keys accepted without an input error |

The gate tool check compares the versions in [Gate tools](#gate-tools), in the
other workflows, and in the composite actions with each tool's reference
workflow pin: `coverage.yml` for `cargo-llvm-cov`, `ci.yml` for
`cargo-machete`, `cargo-deny`, and `cargo-nextest`. `coverage.yml` holds two `cargo-llvm-cov`
pins at one version; `ci.yml` holds two `cargo-nextest` pins at one version.
The two `cargo-nextest` pins of `coverage.yml` are not reference pins; the
check compares each with the reference version.
The first pin of each tool is its reference pin. The check's header defines the
accepted line shapes, and its self-test runs it on fixture trees with one drift
form per case.

### Windows storage regression (CI-only)

CI runs three parallel jobs on Windows runners covering the behaviors that
differ on Windows and cannot be exercised locally on macOS/Linux. There is no
local equivalent off Windows.

- `windows-storage` tests the audit-log module (including the writer's
  sidecar-lock semantics, where `LockFileEx` on the log file itself would block
  readers) and the approval / toolset-grant store persistence tests, scoped to
  `stellar-agent-core`, plus the headless keyring, Windows identity, DPAPI, and
  the MPP store. Changes to `audit_log`, the approval store, or file-locking
  behavior should expect this job to be the deciding signal. It ends with Clippy
  over the workspace, with `mainnet-write` off.
- `windows-libraries` runs the smart-account library suite and the MCP rule
  tools.
- `windows-console` tests the MCP console events with the feature off, then on.

Together they hold eight prebuilds and eleven timed commands: storage four and
five, libraries two and two, console two and four. Each execution uses the
package selection, features, and host target of its preceding prebuild in the
same job; no job reuses another job's build. The two core regression steps
share one prebuild; the other package selections each have their own.
The storage library suites pass `--no-default-features`, and the
console-event suites use paired feature-off and feature-on builds.
The log checks require one DPAPI pass, three shutdown passes, and four
driver passes.
The other six commands require positive totals for each named target and a
passed test in every specified filter family. A positive aggregate cannot cover
an empty target or filter. Each timed step runs under `set -euo pipefail`, so
command failure and timeout fail the step before any log check.

The three jobs share one setup: `windows-2025`, a 90-minute timeout, the same
checkout, Rust toolchain (with `clippy`), and Python 3.13 steps, and a
rust-cache step with the `windows-storage` prefix, `cache-on-failure`, and the
push-only save. The action adds the job ID to each cache key, so each job
caches its own build. Each job sets `CARGO_PROFILE_TEST_DEBUG: "0"`.
`ci-result` requires all three jobs, and the workflow invariant check pins each
job's setup and its ordered steps.

### Platform keyring (CI-only) and deployment scripts

CI runs a `platform-keyring` job on an Ubuntu runner. It starts GNOME Keyring
in a private D-Bus session and runs `keyring_platform_roundtrip` in
`stellar-agent-network`. The test writes, reads, and deletes one entry through
the Secret Service store that the binaries register. It is ignored by default,
because a local run writes to the keyring of the person at the machine, so a
local check only builds it:

```sh
cargo test -p stellar-agent-network --features live-platform-keyring --test keyring_platform --no-run
```

The `deploy-scripts` Linux leg runs for every change that is not documentation only.
Its macOS leg runs on every push, on pull requests into `main`, and on pull
requests into `next` that change or delete a deploy input listed above.
Dispatches and uncertain diffs also run macOS; documentation-only changes skip the job.
The Linux leg runs shellcheck on `scripts/deploy/`, and each selected leg runs
the deployment harness:

```sh
bash scripts/deploy/test-deploy.sh
```

The harness renders the wrapper and sudoers templates into a temporary root
and runs them against logging stubs. It needs bash, python3, and perl with its
`Digest::SHA` module, and no root, sudo, or network. On Linux it also needs
`getfacl` and `setfacl` from the `acl` package, which the Linux leg installs:
the Linux wrappers read ACLs with `getfacl`, and the harness builds Linux ACL
fixtures with `setfacl`.
Each host checks the wrappers against its own `stat`, `pgrep`, and ACL tool:
`ls -lde` on macOS, `getfacl` on Linux. The preflight runs shellcheck and the
harness when a file under `scripts/deploy/` changes.

The `providers` form of `provision` reads a TOML fragment on standard input.
It accepts `oracle_provider_url` only on one top-level line, in double quotes
without a backslash or in single quotes, optionally followed by a comment:

```toml
oracle_provider_url = "https://oracle.example/v1" # production oracle
```

A multi-line string refuses with the reason that the value is a multi-line
string. An escape sequence refuses with the reason that the value holds an
escape sequence. Both reasons say how to write the value.

On macOS, `cli-launch keychain-access-lists` runs
`security dump-keychain -a` on the wallet account's login keychain. It is a
tier B form, which accepts an absent profile and requires a present one to
be account-owned with mode 0600, no symlink, and no ACL entry that grants
access, is exempt from the mainnet state check, and refuses any further
token with exit 64. The command prints item attributes and access lists,
never secret data.

## Test tiers

Tests fall into two tiers, selected by per-crate Cargo features.

### Offline tests

Unit, integration, and doc-tests run with no network access. They are the default
under `cargo test`. The feature flags that gate the offline test surface, all
declared on individual crates (and on `stellar-agent-test-support`), are:

- `test-helpers`: exposes test-only helpers and fixtures. Must not be enabled in
  production builds.
- `test-hooks`: test-only observation and fault-injection hooks in
  `stellar-agent-network`, `stellar-agent-nonce`, `stellar-agent-pool`, and
  `stellar-agent-smart-account`.
- `test-loopback`: loopback test surface in `stellar-agent-network`
  (`friendbot::fund_with_friendbot_allowing_loopback`,
  `validate_rpc_url_allowing_loopback`, and loopback addresses in the
  counterparty fetch address check) and the
  `accounts create --fund-with-friendbot` hook in `stellar-agent-cli` (active
  only with `STELLAR_AGENT_TEST_FRIENDBOT_LOOPBACK=1`).
- `testnet-helpers`: keypair generation, Friendbot HTTP, and live-network client
  helpers in `stellar-agent-test-support`. Pulled in transitively by the
  `testnet-acceptance` feature of the crates that submit on-chain.
- `verifier-registry`: temp-dir-backed verifier-registry fixtures in
  `stellar-agent-test-support`.
- `wiremock-helpers`: `wiremock`-based HTTP doubles in
  `stellar-agent-test-support`.

The CI `test` shards and `test-extra` job and the Coverage workflow run the offline tier
with `--features test-helpers,test-hooks,test-loopback,verifier-registry`.

The mainnet toolset test
`tools::toolsets_mainnet_tests::public_late_toolset_commit_signs_fresh_bounded_approved_intent`
commits twelve payments through one run and its durable history. Its first case
waits on real clocks until approval creation plus 50,000 and plus 61,000
milliseconds. The other eleven cases move one virtual clock, installed through
`install_wall_clock`, to the same boundaries: core, policy, server, and nonce
time read it on the test thread, and the mounted RPC responders read it through
the fixture slot. At each virtual boundary the test checks that every clock
shows the exact timestamp. Network deadlines keep Tokio's real timer. The test
needs `mainnet-write`; a feature-off run selects none of it.

MPP changes can reproduce their focused protocol and security checks and
both binary adapters with:

```bash
cargo test -p stellar-agent-mpp
cargo test -p stellar-agent-core -p stellar-agent-approval-ui \
  -p stellar-agent-approval-remote
cargo test -p stellar-agent-cli -p stellar-agent-mcp
bash .github/scripts/publish-crates.sh --check
bash .github/scripts/test-publish-crates-check.sh
bash .github/scripts/package-skill.sh --check-source
bash .github/scripts/check-no-direct-sasignersetbaselined-emit.sh
bash .github/scripts/test-check-no-direct-sasignersetbaselined-emit.sh
```

Release preparation rebuilds the skill archive with `bash .github/scripts/package-skill.sh`,
verifies it with `bash .github/scripts/package-skill.sh --check`, and runs `bash .github/scripts/preflight.sh --full`.
A pull request into `next` leaves the archive for release preparation.

Release preparation must bump the workspace and every internal dependency pin
to the next unpublished version before verifying the packaged MPP crate with
`cargo package -p stellar-agent-mpp`. Before that bump, Cargo correctly resolves
the already-published registry copies of the current-version `core` and
`network` crates during package verification; those copies do not contain the
new MPP APIs. `cargo package -p stellar-agent-mpp --no-verify` may be used on the
feature branch to inspect the source archive, but it is not a substitute for
the post-bump verification.

Release preparation also bumps the version pins in the documentation and the
crate READMEs, which a CI check compares with the workspace version.

Release preparation creates the dated version section below a fresh
Unreleased heading. It runs the fold before tagging:

```bash
python3 .github/scripts/changelog.py release --version VERSION
```

Review the folded entries and fragment deletions before merging the
preparation pull request to `main`.
Rerun release mode when pending fragments remain.
Tag only the merged, passing commit with no pending fragments.
See [Releasing](releasing.md#cut-a-release-tag) for the full sequence.

MPP storage uses the same cross-platform locking contract as the approval and
policy stores. Windows CI must cover MPP state lock contention, atomic replace,
symlink/reparse-point refusal, tamper failure, and restart behavior whenever the
store changes. `stellar-agent-mpp` has an explicit 90% offline line-coverage
floor in `check-coverage.py`; live SDK/RPC paths do not justify weakening parser, state, or signing
branch coverage.

### Live testnet-acceptance tests

The `testnet-acceptance` feature gates end-to-end tests that hit the live Stellar
testnet RPC and Friendbot. These tests are not run under default `cargo test`; each
is enabled per crate. For example:

```bash
cargo test -p stellar-agent-mcp --no-default-features --features testnet-acceptance \
  --test sep43_sign_and_submit_transaction_testnet_acceptance
```

The MCP suites that compile the shared `tests/common` module start the
`stellar-agent` executable as a server child. Before such a suite, build the
CLI and MCP tests together with the same flags; `run-testnet-acceptance.sh`
runs this prebuild for them:

```bash
cargo test -p stellar-agent-cli -p stellar-agent-mcp --no-default-features \
  --features testnet-acceptance --no-run
```

```bash
cargo test -p stellar-agent-network --no-default-features \
  --features testnet-acceptance,test-hooks --test oracle_outcome_testnet_acceptance
```

The `testnet-acceptance` feature is dev- and CI-only and must not be enabled in any
release-artifact feature set. The crates that submit on-chain (for example
`stellar-agent-defindex`, `stellar-agent-dex`,
`stellar-agent-stablecoin`) pull `stellar-agent-test-support/testnet-helpers` in
through their own `testnet-acceptance` feature. A sibling `testnet-integration`
feature on `stellar-agent-sep10`,
`stellar-agent-smart-account`, and `stellar-agent-smart-account-acceptance`
gates their live suites the same way; the serialized driver and the
`Testnet acceptance` workflow run both. The unpublished acceptance member
holds the smart-account suites that need a browser, the MCP server, the
WebAuthn bridge, or the SEP-48, DeFi, DeFindex, and soroban-spec-tools
crates, so a test build of `stellar-agent-smart-account` alone compiles none
of them.

Transaction suites require network reachability to testnet RPC and Friendbot.
The provider preflight below uses only RPC `getNetwork` requests. Testnet is
the default network; Friendbot funding is testnet-only. The local driver defaults
to `MAINNET_WRITE=off`; workflow dispatch defaults to `mainnet_write=true`.
The driver passes `--no-default-features` to every suite.
With `MAINNET_WRITE=on`, each suite of a crate that declares a
`mainnet-write` feature also enables that feature, which is the build the
binaries ship by default. A crate without the feature builds as with
`MAINNET_WRITE=off`. Any other value fails the run before the first suite.
Either way the suites run against testnet, so these tests establish no
live-mainnet acceptance.

#### Three-provider preflight

`provider_preflight_testnet_acceptance` in `stellar-agent-cli` checks three
configured providers using protected Stellar Testnet identity rules. Each role
must report the actual Testnet passphrase and a supported protocol version.
Only `getNetwork` is called. Successful responses cannot establish independent
administration: the acceptance operator attests that all three operators are
independent. All three normalized hosts and operators must differ, including
the secondary/oracle pair. Missing prerequisites fail the test.

Supply `STELLAR_AGENT_ACCEPTANCE_PROVIDERS` as inline TOML text, never a filename.
It has no profile defaults or overlays. Schema version 1 requires these fields:

| Table | Required fields |
| --- | --- |
| Root | `schema = 1`, `environment`, `configuration`, `chain = "stellar:testnet"`, `pairwise_independent = true` |
| `primary`, `secondary`, `oracle` | Credential-free `url`, matching `host`, nonempty administering `operator`, and an `authentication` table |
| `secondary`, `oracle` | `independent_of_primary = true` |
| `platform` | Public `reference`, explicit `no_secret`, and `secret_refs` array |
| `remote` | Public `origin`, `rp`, `reference`, and `tls` table |
| `remote.tls` | Public `reference`, explicit `no_secret`, and `secret_refs` array |

The `environment` and `configuration` identifiers contain 1–128 ASCII letters,
digits, underscores, dots or hyphens. `STELLAR_AGENT_ACCEPTANCE_ENVIRONMENT`
must equal the manifest's environment. Every setup reference is nonempty;
`no_secret = true` requires an empty `secret_refs` array, while false requires
nonempty reference strings. These are public provisioning references, not
wallet readiness or signed-origin/TLS proof. This stage opens no wallet keyring
or TLS key. Unknown fields, including secret-value fields, are refused.

Each role's authentication is explicit: `mode = "public"` permits no secret
reference, placement or injected slot. `mode = "credential"` requires
`secret_ref` and an existing RPC credential `placement` table (header, query or
path, as described in [Provider credentials](../profiles.md#provider-credentials)).
All placements and URL compatibility are validated before credentials resolve.
Use these fixed per-role process environment slots:

| Role | Selected reference | Secret value |
| --- | --- | --- |
| Primary | `STELLAR_AGENT_ACCEPTANCE_PRIMARY_SECRET_REF` | `STELLAR_AGENT_ACCEPTANCE_PRIMARY_CREDENTIAL` |
| Secondary | `STELLAR_AGENT_ACCEPTANCE_SECONDARY_SECRET_REF` | `STELLAR_AGENT_ACCEPTANCE_SECONDARY_CREDENTIAL` |
| Oracle | `STELLAR_AGENT_ACCEPTANCE_ORACLE_SECRET_REF` | `STELLAR_AGENT_ACCEPTANCE_ORACLE_CREDENTIAL` |

The selected reference must equal that role's `secret_ref`. Values stay in the
process environment and zeroizing memory, never the manifest or attempt logs.
All credentials must resolve before the first request. No role borrows another
role's credential, retries anonymously, or switches endpoints. Do not put
secrets in provider URLs, including arbitrary path segments.

Run the direct CLI integration target with `--no-default-features --features
testnet-acceptance --test provider_preflight_testnet_acceptance`, then repeat
with `--features mainnet-write,testnet-acceptance`. Alternatively select
`FILTER=provider_preflight_testnet_acceptance` through the serialized driver,
with `MAINNET_WRITE=off` and `on`. This target needs no keyring. Its registry
index is 59, so it belongs to `SHARE=2/2`; an unset share selects it too.
A complete result records the configuration identifier, actual chain, compiled
build capability and each role's authority/protocol observations. Every invocation
revalidates configuration and probes again using one bounded deadline.

CI obtains the maintained environment name from repository configuration
`TESTNET_ACCEPTANCE_ENVIRONMENT`, validates it in the uncredentialed config job,
and uses the output to select the credentialed execution environment.
`TESTNET_ACCEPTANCE_PROVIDERS_V2` and the three `TESTNET_ACCEPTANCE_<ROLE>_SECRET_REF`
variables are repository variables. The roles are PRIMARY, SECONDARY and ORACLE.
The secrets they name remain acceptance environment secrets. Each attempt
generates its own TLS, owner and signer material, so no workflow step maps such
a secret.
The config job refuses the release-signing environment and references beginning
with `APPLE_`, ignoring ASCII case. It also refuses malformed secret names.
It hands the checked references to the execution jobs. Each execution job stops
before its script runs when a reference differs from the checked value.
The workflow maps these values to the fixed process slots above. Empty CI role
bindings are unset; nonempty public-role bindings are refused.

The uncredentialed `provider-build` job compiles only the selected preflight
target without running it. The credentialed `provider-execution` job installs
and compiles nothing. It downloads this run's artifact beneath `runner.temp`
and verifies revision, target, feature state, share and filter metadata before
executing the binary. Missing or mismatched artifacts fail without rebuilding.
The runner requires `PROVIDER_ARTIFACT` and `TESTNET_ATTEMPT_DIR` before work.
It also requires `FILTER` to be set; an empty value selects preflight.
The build driver and runner resolve relative artifact and attempt paths from the caller's working directory.
Temporary output lives in the attempt directory and is removed on exit;
retained attempt logs, statuses and metrics remain available.
Both legacy shares explicitly delegate the provider, oracle outcome, platform and
browser targets; the final workflow result requires both legacy shares, all three
separate execution jobs and their four uncredentialed builds.
Local driver execution still runs the target directly. Both paths reuse
cargo-free attempt handling and retain first failures even after diagnostic
retry success. The existing suites keep their uncredentialed route.

#### Oracle outcome verifier

`oracle_outcome_testnet_acceptance` in `stellar-agent-network` drives the submit
path's oracle verifier through its `test-hooks` entry against the manifest's
oracle. It funds an ephemeral account through Friendbot and submits two ordinary
payments through the manifest's primary: one applies, one fails on chain.
The failed hash must return the code of the primary's own answer. The applied
hash and a hash that names no transaction must confirm nothing.
It validates the complete provider manifest before resolving credentials or
building clients, including when a filter selects only this target.
It reads the primary and oracle roles and their credential slots as above, uses
no keyring and unlocks no protected route. Its evidence names only the oracle
URL's redacted authority.
Run the direct target with `--no-default-features --features
testnet-acceptance,test-hooks --test oracle_outcome_testnet_acceptance`, then
add `mainnet-write`. Its registry index is 62, so it belongs to `SHARE=1/2`; an
unset share selects it too.
In CI the uncredentialed `oracle-build` job builds it without a share pin, and
the credentialed `provider-execution` job runs the prebuilt binary through
`run-oracle-outcome.sh` after the provider preflight. That runner checks the
artifact metadata as the provider runner does, with an empty share.

Provider acceptance requires successful observations in both feature states.
The helper labels injected adapters with `evidence = "provider-preflight-offline"`.
Only successful execution through the live adapter emits
`evidence = "provider-preflight-complete"`. This check
does not establish platform readiness, signed provisioning, witness freshness,
signed fee authority, consent, payment or runtime activation. Later acceptance
stages must revalidate their consumed configuration and satisfy those checks.

#### Protected platform provisioning

`platform_provisioning_testnet_acceptance` requires a real Linux Secret Service
store and the same three-provider configuration. Its exact live test is
`protected_testnet_platform_provisioning_is_ready`. A successful provider
preflight or backend label alone is insufficient. Every invocation validates
public inputs and references, resolves all values, and probes the three actual
Testnet endpoints before creating wallet state or opening the native store.

Supply `STELLAR_AGENT_ACCEPTANCE_PLATFORM` as inline TOML with schema 2 and no
unknown or duplicate fields. These public fields are required:

| Fields | Meaning |
| --- | --- |
| `schema`, `environment`, `configuration` | Version 2 and the same provider-manifest identity |
| `setup`, `no_unlock_secret` | `linux-secret-service-session-v1` and `true` |
| `prefix` | ASCII profile-name prefix beginning `acceptance-`, at most 48 bytes |
| `approval_export` | TOML string containing the existing public enrollment JSON export |
| `rp_id`, `origin_mode` | Explicit RP and `local` or `signed` mode |
| `preset`, `asset` | Existing spending preset and `XLM` or Testnet `USDC` |
| `unlisted_budget`, `total_budget` | Explicit boolean preset settings |
| `classic_max_fee_per_op_stroops`, `contract_transfer_max_fee_stroops` | Nonzero signed fee caps |

`tolerated_loss` and `typical_payment` are amount strings required by the chosen
preset. Signed origin mode requires `approval_origin` alone. The parent
generates a leaf for that origin's host in memory, keeps its SPKI pin and drops
the key and CA; the existing origin/pin validators apply to that pin. A record
that still carries `owner_secret_ref`, `signer_secret_ref` or
`approval_cert_spki_sha256` refuses, as does schema 1. Local mode uses the
existing `localhost` RP and has no origin. Only credential ID
and public key are consumed from the export. Its profile, RP, fingerprint and
rendered policy entry supply no binding authority. The owner signs the
credential in this attempt's policy. Obtain a genuine public export from the
existing enrollment ceremony; this harness does not exercise its authenticator.

The provider manifest's `platform.reference` must equal the fixed setup above,
with `no_secret = true` and `secret_refs = []`. There is no keyring-unlock
reference or secret-value slot. Each attempt, including a diagnostic retry,
starts a dedicated D-Bus session and a foreground GNOME Keyring daemon with `--unlock` and
private temporary data and runtime directories. A fresh random unlock value is
generated inside that execution step, retained in memory and sent through
the owned daemon's stdin, which Python closes after writing. It is never a command argument, file or log.
The Python session process owns a foreground `dbus-daemon` with its socket inside the attempt's mode-0700 directory.
On TERM, INT, or HUP, it terminates and waits for the worker while the keyring daemon and bus still run.
Teardown stops the worker, keyring daemon, and bus daemon in that order. It
removes session directories only after every process terminates and cleanup
succeeds. A teardown failure fails the attempt, retains its root and remaining
state, and preserves the primary error. A keyring daemon or bus that exited
before teardown began is a primary failure: teardown still removes the session
directories. Only a daemon or bus that fails or exits abnormally in response to
teardown is a teardown failure. Operators supply package/service
availability and session permissions.

The `fresh-owned-home` worker generates the owner and the signer seed once, in
memory, from the OS random source after its own input checks. They must derive
distinct identities. Each seed goes only to its explicit seed ceremony through
that command's environment; no file, log or other process receives it. The
parent, the session and the `validate-only` worker generate and read no seed.
The parent passes the generated pin to the session and both worker modes in the
internal `ACCEPTANCE_APPROVAL_PIN` slot; it is the only generated value that
crosses a process boundary. The slots `STELLAR_AGENT_ACCEPTANCE_OWNER_SECRET_REF`,
`STELLAR_AGENT_ACCEPTANCE_OWNER_SEED`, `STELLAR_AGENT_ACCEPTANCE_SIGNER_SECRET_REF`,
`STELLAR_AGENT_ACCEPTANCE_SIGNER_SEED`, `STELLAR_AGENT_ACCEPTANCE_TLS_SECRET_REF`
and `STELLAR_AGENT_ACCEPTANCE_TLS_BUNDLE` are retired: a present one refuses
before any generation, in the harness and in the prebuilt entrances.
Provider reference/value slots remain those listed above; credential-mode values
are enrolled via stdin with their exact role placement. Public roles create no
credential entry. Actual repository secret names are operator configuration,
not defaults supplied by the harness.

Set `EXPECTED_REVISION` to the checked-out 40-character lowercase commit SHA.
Direct execution and platform bundle creation compare it with the checkout before
reading provider credential values or compiling the bundle.
For direct Cargo execution, set `STELLAR_AGENT_TEST_KEYRING=platform` and
`STELLAR_AGENT_TEST_LIVE_PLATFORM_KEYRING=real-platform-keyring`, and unset both
`STELLAR_AGENT_KEYRING_BACKEND` and `STELLAR_AGENT_HEADLESS_KEYRING_KEY`. Run from
the checkout with all required operator inputs:

```bash
cargo test -p stellar-agent-cli --no-default-features \
  --features testnet-acceptance,live-platform-keyring \
  --test platform_provisioning_testnet_acceptance \
  protected_testnet_platform_provisioning_is_ready -- --exact --nocapture
```

Repeat with `mainnet-write,testnet-acceptance,live-platform-keyring`. Both legs
contact actual Testnet and must pass at the same source/configuration revision.
Through the driver, select `FILTER=platform_provisioning_testnet_acceptance`,
`STELLAR_AGENT_TEST_KEYRING=platform` and `MAINNET_WRITE=off`, then `on`.
The driver clears headless selectors on explicit platform selection; direct
execution refuses contradictions. Index 60 belongs to share `1/2` and
`browser_origin_testnet_acceptance` at index 61 belongs to share `2/2` in the
65-suite registry (33/32). An unfiltered local headless run now fails before
building. Unrelated headless legacy filters remain supported.

CI keeps legacy storage selection separate. `platform-build` installs only
`libudev-dev pkg-config` and performs one integration-only `cargo test --no-run
--message-format=json` invocation per selected feature leg. The artifact records
must identify exactly one non-test `stellar-agent` binary and one test harness,
with matching features. `platform-execution` installs `gnome-keyring dbus`, uses
the maintained environment and executes no Cargo, compiler, toolchain or cache.
It consumes `TESTNET_ACCEPTANCE_PLATFORM_V2` and the provider inputs. The shared
`run-testnet-attempt.sh --platform-prebuilt` entrance requires
`STELLAR_AGENT_ACCEPTANCE_BUNDLE`, `TESTNET_ATTEMPT_DIR`, `EXPECTED_REVISION`,
`MAINNET_WRITE`, `SHARE` and `FILTER`. The last two must be set; empty values
select all shares and targets. It verifies
current-run metadata and digests, then sets `STELLAR_AGENT_ACCEPTANCE_CLI` to the
verified sibling executable. A prebuilt run never falls back to
`CARGO_BIN_EXE_stellar-agent` or searches PATH. Missing or stale artifacts fail
without rebuilding. Runtime libraries must be installed on the execution host.
Local attempts remove their temporary build bundle on exit, including build
failures. Temporary platform output logs are removed on exit; retained attempt
logs, statuses and metrics remain in the attempts directory.

Each attempt creates a fresh nondefault profile and marked `home/` inside an
owned attempt root. Session and temporary directories are siblings of that
home, so session startup preserves the worker's fresh-home check.
After protected V1 init and oracle authoring, it losslessly edits only the
configured secondary URL and provider fields, preserving other profile bytes,
then uses the ordinary profile loader with no overlays. All three persisted
role records must match the manifest before audit creation or enrollment.
Equivalent quoted values keep their original bytes.
Audit-key creation precedes owner enrollment, signer enrollment/binding and key
ceremonies. Initial owner signing, enablement, re-signing, a verified production
policy load and two compare-only enablement checks must all succeed.
Each check compares the owned files and provisioned keyring coordinates before
and after the call and refuses any change.
`--state` reports nonce presence; `--check` verifies the installation. Live
readiness additionally requires current keyed/anchored audit facts and the
primary endpoint's identity, health and ledger time under one bounded deadline.

Owned keyring coordinates are registered before creation, including audit
companions and window generation. Explicit cleanup verifies absence and fails
the attempt on removal failure, preserving any earlier error.
Cancellation signals the Python session process, which terminates the worker and waits for its cleanup with both services available.
Cancellation
observed after worker exit also refuses success. Abrupt process or host loss
cannot guarantee cleanup: identify residual temporary directories by the
`platform-session-` prefix and the dedicated attempt profile namespace. With
all attempt processes stopped, operators remove only that attempt's session,
home and helper-derived coordinates; never enumerate/delete an unrelated store.
No wallet-home archive or raw child transcript is retained. Successful evidence
contains source/build/configuration/setup identity, public verification results,
audit count/digest/time and readiness time, and is complete only after cleanup.
Offline fixtures cannot emit the live completion label. Neither this result nor
provider preflight authorizes a later transaction. Browser consent, payments,
transaction-time witnesses and runtime activation require their own evidence.

The MPP acceptance target also requires Node.js and pnpm for the pinned released
`@stellar/mpp` server harness. Its package and lock files must contain the exact
SDK/runtime versions. The suite is registered in the serialized driver and a
skip marker does not count as MPP acceptance.

The x402 acceptance targets are `x402_exact_testnet_acceptance` in
`stellar-agent-x402` and `x402_create_payment_testnet_acceptance` and
`x402_authenticated_payment_testnet_acceptance` in `stellar-agent-mcp`, each
under `testnet-acceptance`. They need Friendbot and the testnet RPC, and the
authenticated leg also needs a live SEP-10 session with
`testanchor.stellar.org`. Every positive leg pays the native SAC between
distinct funded accounts and fails when a prerequisite is unavailable; none
skips. The settlement leg re-sources the payment to a third funded account,
refreshes its resource data with a simulation, submits it, and checks that the
payer and recipient balances move by exactly the amount. The witness leg
`a6_create_payment_with_witness_passes` pays the native threshold floor with the
acceptance endpoint as the oracle and checks the passed witness on the result
and on the `x402_payment_authorized` row. Each leg prints the
endpoint protocol and the ledgers `L`, `H`, and `R` the payment checked, and
fails on a protocol outside the supported range. Acceptance evidence is a run
in which every positive leg passed; a run with an unavailable prerequisite is
no evidence.

To run the full live leg, use the serialized driver, which paces the suites so
Friendbot and the RPC load balancer are not hit back-to-back:

The full selection and both shares require only the provider and platform inputs
listed above. No stored TLS, owner or signer slot may be present. Set
`EXPECTED_REVISION` to the checkout's full commit hash.

```bash
STELLAR_AGENT_TEST_KEYRING=platform .github/scripts/run-testnet-acceptance.sh # everything
FILTER=stellar-agent-dex .github/scripts/run-testnet-acceptance.sh   # one crate
SHARE=1/2 STELLAR_AGENT_TEST_KEYRING=platform .github/scripts/run-testnet-acceptance.sh # first share
MAINNET_WRITE=on STELLAR_AGENT_TEST_KEYRING=platform .github/scripts/run-testnet-acceptance.sh # mainnet-write build
```

`SHARE=k/N` selects zero-based registry indices `i` where `i % N == k - 1`, preserving registry order. Unset or empty `SHARE` selects all suites. Other values require positive decimal integers with `k <= N`; invalid values refuse before any build.

`FILTER` applies inside the selected share. A filter matching no registered suite refuses in every share. A share with no matching entries reports zero selected suites and succeeds.

The driver enforces a completeness guard: it fails the run if any
`tests/*testnet*.rs` or `tests/*_browser_acceptance.rs` file outside paths containing
`fixtures` is missing from its suite list, so a new live suite must be added to `SUITES` in
`.github/scripts/run-testnet-acceptance.sh`. The self-test
`.github/scripts/test-run-testnet-acceptance.sh` checks the suite list against
the files in both directions, the browser suite list, the feature selection,
and the refusal of an unknown `MAINNET_WRITE` value. The `release contracts` CI
job runs it with a 30-minute job timeout. The budget covers the signer-set
baseline self-test, workflow invariant cases and mutation controls, and the
other release contract checks.

A share with locally selected legacy suites first builds their isolated CLI.
A failed build stops the share before any suite. The protected platform and
browser targets each build their own matching harness and CLI bundle as
described above. The legacy feature-off command is:

```bash
cargo build --locked --release -p stellar-agent-cli --bin stellar-agent \
  --no-default-features --features test-helpers \
  --features stellar-agent-network/test-helpers
```

The on state replaces `test-helpers` in the first feature argument with
`mainnet-write,test-helpers`. Dependency helpers isolate keyring and storage
paths as in the CLI child tests. Product features and release builds keep
their definitions. The five caps, list-rules, and horizon CLI tests fail
before network access if the binary is missing, unreadable, or lacks isolation.
Each child uses a marked `StateSandbox` through `cli_child::cli_command`.

A first failed attempt keeps the suite and share failed. Ordinary test
failures get one diagnostic retry after 60 seconds; browser suites can get
a third attempt after 90 seconds. A build error, zero-test pass, or record setup
failure gets no retry. A browser attempt gets none either when its log holds
`field=payment_sent`: the `pay` child left a submitted receipt, its end is
unconfirmed, or a payment, settlement or replay check failed.
An attempt that ends without that
report, or that fails in a later stage after a proven payment, is retried and
pays again.
Each attempt retains `<suite>.attempt-<n>.log` and
`<suite>.attempt-<n>.status` under the repository's `target/tmp/testnet-attempts/`.
Output streams live to the job log. A `.metrics` sidecar retains elapsed seconds
and the skip count across the logging pipeline. A directory or record reservation
failure fails the share with its own note in the summary.
`TESTNET_ATTEMPT_DIR` overrides that directory. Existing records are never
replaced or deleted; another invocation continues the numbering.
Sourcing the driver preserves the caller's working directory.
The driver resolves relative `STELLAR_AGENT_ACCEPTANCE_BUNDLE`, `STELLAR_AGENT_ACCEPTANCE_CLI`, `PROVIDER_ARTIFACT`, `TESTNET_ATTEMPT_DIR`, `GITHUB_STEP_SUMMARY`, and `STELLAR_AGENT_PAYMENT_EVIDENCE_DIR` paths from the caller's working directory.
The attempt runner resolves relative `STELLAR_AGENT_ACCEPTANCE_BUNDLE`, `STELLAR_AGENT_ACCEPTANCE_CLI`, and `TESTNET_ATTEMPT_DIR` paths from the caller's working directory.
`main` then changes to the repository root before running Cargo or the harness, and `--platform-once` and `--browser-once` create a missing attempt directory before writing temporary logs.
The driver locates its own repository files through a single repository root.
Suite discovery matches paths relative to the repository root, so checkout directory names do not affect the inventory.
If changing to that root or listing suite files fails, the driver reports the failure on stderr and refuses the run.
A successful empty listing remains valid.
The summary lists every attempt status for each suite whose first attempt failed.

Each result line carries the wall seconds of the last attempt.
A retried suite also carries the seconds of all its attempts.
Console and workflow summary headers name
the share, selected suite count and build, `mainnet-write off` or `mainnet-write on`.
The summary closes with the leg's wall time. In a workflow run the step summary table has a `seconds`
column with each suite's seconds across its attempts.

The same script backs the `Testnet acceptance` workflow
(`.github/workflows/testnet.yml`), which runs on manual dispatch and on a
weekly schedule; it is deliberately not part of per-push CI. A dispatch takes
an optional suite filter input, a `keyring` choice of `headless` (the default)
or `platform` for legacy native-capable suites, and the boolean `mainnet_write` input,
which defaults to `true`. The boolean `full_run` defaults to `false` and controls
continuation after failure; it never changes the selection.

The checkout-free `config` job chooses the feature state once.
A schedule computes `floor((epoch_seconds - 345600) / 604800)` at job start:
even weeks use on, odd weeks use off. Weeks begin Monday at 00:00 UTC.
Rerunning failed jobs retains the config output; a full rerun within the same
Monday-to-Sunday week computes the same state.

The workflow chains `acceptance-1` with `SHARE=1/2` and `acceptance-2` with
`SHARE=2/2`. Each job has a 360-minute limit. The second job waits for the first
and requires successful config and either successful share 1, or failed share 1
with `full_run=true`. A canceled workflow never starts share 2.
Scheduled jobs require `refs/heads/main` and honor `TESTNET_SCHEDULE=off`.
The completion job uses the same schedule guard with `always()`.
For enabled runs it fails if any required job fails or is skipped.
Manual dispatch bypasses the schedule switch. Workflow concurrency serializes runs,
and each driver serializes its selected suites. Both jobs use the filter,
build selection, browser setup, and secondary RPC environment. Each job then
checks its payment evidence with `check-payment-evidence.py`.
Both jobs explicitly check out `github.sha` and verify HEAD before the driver.
Every evidence row must match that revision and the config feature state.
The checker requires all selected payment tests, including the full filtered
registry when live execution has no share. Local fixture selection stays separate.
Validation also runs with Python optimization enabled. Missing fields name their
row and key. Schema, ledger, and send/debit counts require integers excluding
booleans; amounts reject booleans before conversion. File-level errors retain
the filename followed immediately by the original matrix or zero-case diagnostic.
The offline self-test accepts no arguments or exactly `--case` with `payment`,
`workflow`, `binary`, `records`, `attempts`, or `parser`. Other arguments exit 2
with usage before checks. The parser case verifies routing with stub check bodies.
Each legacy share uploads evidence and attempt records on every outcome; its
artifact names include the feature state and `github.run_attempt`.
Both shares keep the cache prefix `testnet` and share `testnet-on` or
`testnet-off` through the config output. No artifacts transfer between the two
legacy shares. Separate provider, oracle, platform and browser builds transfer
their current-run artifacts to the corresponding credentialed execution jobs.
The names of these artifacts hold the commit and no attempt number, so a rerun
of the failed jobs uses the bundles of the builds that succeeded in an earlier
attempt.

The browser suites need a Chromium binary on `PATH` (or the `CHROME` env var).
Among them, the presence browser suite
`stellar-agent-approval-remote` / `presence_browser_acceptance`
(feature `operator-enroll-browser-acceptance`) enrolls an approval credential
and drives the mainnet consent pages over loopback HTTP; like the
operator-enroll suite, it needs no testnet. The driver reports each self-skip
as a skip marker in the run summary, so a green leg states what did not
execute.

Both suites also carry HTTPS cases at a signed origin, and these run on Linux
only. Before each attempt of either suite, the driver generates a test
certificate authority and a leaf for `approve.example.invalid` and
`foreign.example.invalid` with `openssl`.
It installs only that authority into fresh NSS databases with `certutil`, from
the `libnss3-tools` package. The databases live in a private directory below
`target/tmp/browser-trust`, which the driver names to cargo in
`STELLAR_AGENT_BROWSER_TRUST_DIR`. The suites start Chromium with that
directory's `home` as its `HOME`, a resolver rule for the test name, and
certificate errors kept fatal. Cargo, the tests and the driver keep their own
`HOME`, and no host trust store or keychain changes. Each suite's trust
control loads a page the test authority issued and refuses a listener whose
leaf another authority issued. The operator-enroll suite enrolls a
credential at the signed origin and exports it only after the terminal
confirmation. The consent suite consents there through the approval link and
refuses an assertion from another origin, a page of another RP, and the
local inbox under the signed policy. A missing tool or a failed import fails the
suite before cargo runs. On another OS the HTTPS cases fail with a message
instead of passing. The self-test covers the setup with stub `certutil` and
`uname` commands and the system `openssl`.

The remote approval crate declares a default-off `mainnet-write` feature that
forwards to the core, network and MCP crates, so `MAINNET_WRITE=on` builds its
suites against the `mainnet-write` build of the crates they drive.

The multicall suites run without extra configuration. The library suite
`stellar-agent-smart-account` / `smart_account_multicall_testnet_acceptance`
(feature `testnet-integration`) deploys the vendored router and submits
native-SAC `symbol` bundles under rule 0 and under a rule other than 0. The CLI
suite `stellar-agent-cli` / `smart_account_multicall_cli_testnet_acceptance`
(feature `testnet-acceptance`) provisions a signed V1 policy on the headless
keyring, registers a freshly deployed router, and submits a bundle through the
test-built binary.
Every live suite that signs a smart-account authorization takes its second
Soroban RPC endpoint from `secondary.url` in `STELLAR_AGENT_ACCEPTANCE_PROVIDERS`.
The endpoint must sit on a host other than the suites' primary for the ledger
witness and cross-RPC check. The helper reads only `schema` and `secondary.url`.
A local legacy run accepts a minimal inline TOML manifest with `schema = 1`
and a `[secondary]` table containing `url`. Provider preflight requires the full manifest.
A suite fails when the variable is unset or the manifest does not parse or validate.
CI sets it from repository variable `TESTNET_ACCEPTANCE_PROVIDERS_V2` in both legacy share jobs.
Different hosts alone do not establish separate administration, so choose a
separately administered provider to exercise independence.
The library suite also reads `STELLAR_AGENT_TESTNET_MULTICALL_ROUTER_ADDRESS`,
which names a deployed router. An override that does not parse fails the suite.

#### Protected browser-origin acceptance

`browser_origin_testnet_acceptance` proves protected Testnet browser enrollment,
signed-origin consent, authenticated consent delivery and mandatory rejection
paths on a real Linux platform keyring with real Chromium WebAuthn. Its sole
test is `protected_testnet_browser_origin_delivers_consent`. It runs with a
fresh CDP **virtual** authenticator (labeled `virtual`) over the runner-local
configured-origin route (`runner-local-configured-origin`). Missing browser,
NSS, CA, keyring or origin prerequisites fail the run; nothing skips.

This target inherits the provider manifest (`STELLAR_AGENT_ACCEPTANCE_PROVIDERS`),
the signed-mode platform manifest (`STELLAR_AGENT_ACCEPTANCE_PLATFORM`) and the
provider slots. It reads no TLS, owner or signer secret: every attempt
generates its own approval-origin TLS material and identities.

The manifest must set `remote.reference = "runner-loopback-v1"`, an HTTPS
`remote.origin` with an explicit port from 1024 through 65535, and `remote.rp`
equal to that origin's host. `remote.tls.reference` must be
`generated-per-run-v1`, `remote.tls.no_secret` must be true, and
`remote.tls.secret_refs` must be empty; `pem-bundle-v1` refuses. The platform
manifest must use `origin_mode = "signed"` with the matching origin and RP.

The parent parses the public records and refuses a retired slot. It checks the
signed origin mode and declared TLS mode before generation. It then
generates, once and in memory, a fresh ECDSA P-256 CA and a leaf for the
route's host, both valid for at most two days, and takes the pin as the SHA-256
of the leaf's SubjectPublicKeyInfo. Pin-bound validation follows: the origin and
pin pair, the policy body, the route, the pair and pin
check with the signed listener's owners, a strict check of the generated CA,
the provider preflight and host prerequisites. The `validate-only` worker reads
inputs, validates the route and opens the TLS files before provider preflight.
A refusal up to here leaves no attempt root. Parent
setup then creates an owned attempt root (`sa-att-*`) containing
`home/`, `tls/`, `runtime/`, and session state, writing fresh mode-0700
directories and mode-0600 PEM files inside `tls/` while refusing existing files
and symlinks. The policy body holds the generated pin before the first owner
signature. The readiness child refuses the pin slot. Browser profiles, NSS databases, generated control keys, session
directories, and non-Chromium temporary files live under that root. On Unix,
the parent also creates a private mode-0700 `/tmp/sa-<12 hex>` directory for
Chromium's `TMPDIR`. Its short path keeps Chromium's `SingletonSocket` below
the 107-byte Unix socket pathname limit, even with a long attempt root.
The parent passes it through `ACCEPTANCE_BROWSER_CHROMIUM_TMP`; it is not
workflow configuration, including workflow or job environments and shell steps.
Only the browser worker receives this variable. Before inspecting the directory,
the worker requires the exact path string `/tmp/sa-` plus 12 lowercase hex digits,
with no trailing slash. It refuses symbolic links, foreign owners, and permissions
other than `0700`. NSS preparation and launcher scripts
stay in `runtime/tmp` inside the root; no credentials enter the short directory.
The session
launcher refuses missing roots, system temporary roots, and home or TLS paths
outside the root. CLI children use their owned home as their default temporary
directory; session children receive an owned temporary subdirectory.
Every spawned executable (shell utilities, the session coordinator, private session daemons, worker,
readiness child, Chromium version probe, `certutil`, Chromium via an
attempt-owned `env -i` launcher, and CLI consent children) starts from a
cleared environment plus a role-specific allowlist so the generated TLS key,
the generated owner and signer seeds, and the provider credentials reach only
the process that needs them.

Host prerequisites require Linux, `certutil` from `libnss3-tools`, a Chromium
binary (`CHROMIUM`, `CHROME` or `PATH`) and a usable CA trust bundle. The peer
helper loads `SSL_CERT_FILE` when set, otherwise
`/etc/ssl/certs/ca-certificates.crt`. An invalid override never falls back. At
least one OS root must be usable; every optional CA certificate must be usable,
and an optional CA cannot rescue an unusable OS bundle. Combined CA PEM bundles
are split and validated certificate-by-certificate before each certificate is
imported into both NSS databases with its own `certutil -A` invocation. Both
browser certificate validation and direct peer SPKI verification remain
mandatory.

The route maps only the configured origin host to `127.0.0.1` and binds the
configured port, preserving URL, SNI, `Host`, RP and SPKI pin. A port collision
refuses. Peer probes support separate dial host/port, SNI and HTTP `Host`
authority. Direct probes against the live listener verify the served leaf SPKI
and confirm HTTP 421 on foreign `Host`, HTTP 403 on foreign `Origin` and HTTP
421 on forwarded headers. The positive browser trusts the generated CA and no
other added issuer. The untrusted-issuer control serves a leaf from a separate
issuer that is absent from that browser, with a wallet pin that matches the
leaf, so the listener starts and the browser still refuses the connection. The
wrong-pin control flips one pin byte and requires the signed enrollment to fail
before any browser starts. Local generated-trust negative controls run in
separate Chromium and NSS profiles and an isolated protected Testnet control
profile inside the worker's existing native keyring and attempt home (never
replacing global native keyring or storage selection) so control roots
never enter the positive browser profile. The foreign-origin control uses its
own control listener, enrolled passkey and same-origin positive check before
producing a foreign-origin assertion, kept distinct from a foreign-RP
`SecurityError`.

The harness drives three distinct public surfaces without CLI TTY automation:

- **Library enrollment**: `start_presence_approval_enroll` (local control) and
  `start_signed_enrollment` (signed remote origin) enroll fresh passkeys before
  initial owner signing; local or preexisting credential substitution refuses.
  Enrollment failure controls exercise cancellation, code exhaustion, expired
  and reused bootstrap codes, mismatched confirmation codes, and authenticated
  registration rejections for wrong challenge, wrong origin, wrong RP, and
  missing UV (`400 registration_invalid`).
  Before positive signed enrollment, the harness closes the failure-control
  browser and creates a fresh profile and virtual authenticator. This removes
  the unlisted resident passkey left by the wrong-confirmation control, so it
  cannot be selected by later discoverable signed login.
- **Short-lived readiness child**: immediately before every consent child
  starts (local inbox and one-shot, signed inbox and one-shot, fresh one-shot
  ceremonies after UV-off cancellation, queued recovery, reject/cancel, `--yes` refusal,
  assertion reuse, the first `pay` child, and both initial and restarted stale-listener children), the
  worker re-executes the single live test binary with an internal readiness
  marker, verifies current audit and endpoint readiness and exits so the parent
  retains no process-cached audit writer lock.
- **Separate real CLI consent children**: pending Payment subjects are seeded
  with an unregistered keyed anchored writer that initializes authenticated
  evidence and drops all handles before consent. Real CLI children then serve
  `approve serve` (local and signed inbox) and `approve --id` (local and signed
  one-shot) for canonical intent and envelope subjects, plus `--yes` refusal.
  Consent verification binds to each consent child's actual handoff origin and
  compares the rendered detail page's nonce, source, destination, decimal
  amount, and stroop count against the authoritative pending state. Cancelling
  a one-shot ceremony with UV off completes that command with
  `approval.presence_canceled` so it cannot yield consent, after which a fresh
  readiness-checked one-shot ceremony completes UV-on approval.
- **One real payment**: Friendbot funds the attempt's signer and owner accounts,
  and the harness waits until the primary and the oracle endpoint show both.
  The signed policy lists the owner account as recipient and asks approval for
  the amount. The configuration must therefore select `XLM`; `USDC` refuses.
  The harness first waits until the policy's balance floor accepts a balance
  read, which takes 300 seconds from the first window write. One limit of 360
  seconds bounds the reads and pauses. Only `account.unread` repeats the read;
  any other error ends the wait with its code.
  A `pay` child waits for consent, is interrupted and must leave no signature.
  An `approve --id` child then delivers the consent through the browser, and a
  second `pay` child with the same business id signs and sends once. The harness
  reads the receipt, approval record, spending window and audit rows. It compares
  them with the transaction that both endpoints report. Both endpoints must agree
  on the balances before the payment. After it, the signer must have lost the amount
  and the charged fee on each endpoint, and the owner must have gained the amount.
  The charged fee must not exceed the fee of the envelope. The evidence names the
  transaction hash and ledger. A cancelled attempt starts no second `pay`. Once
  that child runs, neither a cancellation nor its time limit ends it, because its
  payment may have left. The limit exceeds the sum of the waits inside `pay`, and
  an attempt whose child outlives it fails. When a `pay` child refuses, the
  report names codes that appear as string literals in `code()` or `wire_code()`
  match arms in core's `error.rs` and `policy/mod.rs` or the CLI's
  `common/profile_access.rs`. Other codes report `unlisted_code`. Output without a
  refusal envelope reports `exited_before_ready` before the consent URL, and
  `ceremony_failed` or `unexpected_exit` after it.
- **Settlement and replay** use the same accounts. After the deadline and
  recovery margin, the driver repeats `tx status` while the outcome is unknown.
  Settlement must close the hold and record success for the proven hash. A retry under the same business id must exit zero. A changed
  amount must produce `operation.business_id_conflict`. Both calls must preserve
  the window and approval inbox bytes, receipt, anchored audit tip, source
  sequence and balances at both endpoints. Separate offline runs stall the
  RPC answer and lose the CLI output.

Delivery checks distinguish queued CLI persistence (`audit.outbox_queued`) from
verified delivered consent. Direct delivery confirms the reopened durable record
and anchored audit row. For queued recovery, the harness acquires its readiness
check before holding an unregistered keyed anchored writer (`has_tip_anchor()`)
across one-shot consent, verifies post-verification delivery refusal while held,
releases the holder and verifies once-only drain and repeat identity match.
Mandatory live rejection controls also cover authenticated reject, one-shot
cancel, UV-false refusal, assertion reuse across same/other approvals (while
sign-counter replay is pinned by the mapped owner suite
`signed_origin_listener::sign_counter_create_check_update_matrix`), stale
listener refusal after re-sign requiring a readiness-checked restart, and policy
expiry stopping later stages.

For direct Cargo execution on Linux with all required operator inputs and
`EXPECTED_REVISION` set, run:

```bash
STELLAR_AGENT_TEST_KEYRING=platform \
STELLAR_AGENT_TEST_LIVE_PLATFORM_KEYRING=real-platform-keyring \
cargo test -p stellar-agent-cli --no-default-features \
  --features testnet-acceptance,live-platform-keyring \
  --test browser_origin_testnet_acceptance \
  protected_testnet_browser_origin_delivers_consent -- --exact --nocapture
```

Repeat with `mainnet-write,testnet-acceptance,live-platform-keyring`. Through
the serialized driver, run `FILTER=browser_origin_testnet_acceptance
STELLAR_AGENT_TEST_KEYRING=platform MAINNET_WRITE=off` and `on`. In CI,
uncredentialed `browser-build` installs `libudev-dev pkg-config` and compiles
the matching `stellar-agent` CLI and `browser-origin` harness for `SHARE=2/2`
with every `STELLAR_AGENT_ACCEPTANCE_*` slot unset. Credentialed
`browser-execution` installs `libnss3-tools gnome-keyring dbus`, downloads the
current-run bundle beneath `runner.temp` and runs
`run-testnet-attempt.sh --browser-prebuilt` without Cargo. It verifies manifest
digests, runs up to three attempts (60 s then 90 s cooldowns) and retains the
first failure even if a diagnostic retry passes.

The harness owns Chromium's OS process before awaiting its connection
handshake, and that connection keeps certificate errors fatal. A launch timeout
terminates and reaps that process. A stage panic is a primary failure, not a
cleanup failure: the attempt still stops everything and removes owned state
when that cleanup succeeds. Every attempt stops, waits on, and joins Chromium,
listeners, and child processes. It propagates close, kill, wait, and join failures.
After every child terminates, successful cleanup removes owned keyring entries,
TLS material, browser runtime directories, the short Chromium directory, and the attempt root.
Before removing the short directory, Unix cleanup rechecks its device, inode,
owner and private mode and refuses a symbolic link. An already absent directory
counts as removed. Explicit cleanup and automatic cleanup both record failures
in the attempt's shared state.
Any teardown failure retains
the remaining state, including after successful fallback termination. The
session launcher disarms automatic directory deletion before finalization.
Cleanup failure preserves any primary failure
and prevents the live completion label
`protected-testnet-browser-origin-delivered`. After an abrupt host crash or
unconfirmed termination, remove that attempt's residual `sa-att-*` root,
short `/tmp/sa-*` directory, and dedicated profile coordinates only.
Enrollment-failure, trust-and-admission, reject-and-cancel, stale-listener and
assertion-reuse reports identify their first false check in field order using
a fixed refusal code. Only that check's name leaves the report; no observed
values are printed. The stale-listener check
`changed_pin_returned_redacted_404` uses
`changed_pin_returned_redacted_not_found` to fit the lowercase-letter and
underscore diagnostic boundary.
Browser string waits, including login redirects and presence readiness, report
a distinct fixed code for each call site with field `browser`. The code names
the step; page expressions and observed values stay out of the refusal.
The offline `browser_origin` target tests
orchestration, route/TLS validation, seeding, redaction and cleanup without
Chromium or a native keyring. Neither offline checks nor runner-local
virtual-authenticator evidence establishes public reachability, physical
authenticator guarantees or runtime activation.

#### CAP-85 external-reference suites

Two live suites prove the wallet's handling of contracts whose executable is a
CAP-85 external reference, a Wasm hash that the owning contract can repoint:

- `stellar-agent-smart-account-acceptance` /
  `cap85_external_ref_testnet_acceptance` (feature `testnet-integration`):
  invocation through the reference and its footprint, and the rule-install
  refusal and pin. A transfer signed through a rule whose verifier is the
  reference confirms with the pinned-hash drift check on. After a repoint,
  the suite detects the drift on the execute path (`submit_signed_invoke`),
  on the passkey signing path, and in `verify_rule_wasm_pins`. It also covers
  the SEP-48 spec fetch and the DeFi and DeFindex pin gates.
- `stellar-agent-cli` / `cap85_external_ref_cli_testnet_acceptance` (feature
  `testnet-acceptance`): `smart-account rules create` refusing and then
  pinning the reference, `smart-account execute` confirming through the rule
  and then refusing with `sa.verifier_hash_drift` after the repoint, and
  `smart-account rules verify-pins` reporting drift after the repoint,
  through the `stellar-agent` binary.

Both suites deploy a beacon contract that owns the executable reference,
deploys the reference contract and repoints it. Its source is the independent
Cargo workspace `contracts/cap85-beacon/` (excluded from the wallet
workspace, `publish = false`). The built Wasm, its build record and the build
script live in
`crates/stellar-agent-smart-account/vendor/cap85-beacon/v0.1.0/`; the
smart-account crate embeds it as `cap85_beacon::CAP85_BEACON_WASM` under the
`test-helpers` feature and in its own unit-test build, where the digest test
runs, and pins its SHA-256 in `build.rs`.

To rebuild the beacon, install the toolchain and stellar-cli 28.1.0, built
with host rustc 1.98.0, then run the build script:

```bash
rustup toolchain install 1.98.0 --profile minimal --target wasm32v1-none
RUSTUP_TOOLCHAIN=1.98.0 cargo install --locked stellar-cli --version 28.1.0
crates/stellar-agent-smart-account/vendor/cap85-beacon/v0.1.0/build.sh
```

The script refuses a `stellar` whose first `--version` line is not
`stellar 28.1.0 (c0f4d0da891bbf214c08b8c5035ae6db80e9a3bd)`. It builds a copy
of the tracked source with `RUSTUP_TOOLCHAIN=1.98.0` and
`stellar contract build --locked`, and copies the Wasm into the vendor
directory. It prints the rustc, stellar-cli, and soroban-sdk versions, the
optimizer state and version, and the SHA-256. When the digest changes, update
`REFERENCE.md` in the vendor directory, the `cap85_beacon.wasm` row of
`WASM_PINS` in the crate's `build.rs`, and `CAP85_BEACON_WASM_SHA256` in
`src/cap85_beacon.rs` together.

#### Multicall router

`smart-account multicall` and the live multicall suites submit each bundle
through a deployed router contract. Its source is the independent Cargo
workspace `contracts/multicall-router/` (excluded from the wallet workspace,
`publish = false`). Its one function, `exec`, requires the caller's
authorization, invokes the bundle's entries in input order, and returns their
results in that order. The built Wasm, its build record, and the build script
live in `crates/stellar-agent-smart-account/vendor/multicall-router/v0.1.0/`.
The smart-account crate embeds it as `multicall::MULTICALL_WASM` and pins its
SHA-256 in `build.rs` and in `MULTICALL_WASM_SHA256`. That constant is the
registry's trust anchor. `register-multicall` refuses another digest, a lookup
refuses an entry with another digest, and the submit path requires both RPCs
to report it as the router's on-chain Wasm hash.

To rebuild the router, install the toolchain and stellar-cli 28.1.0, built
with host rustc 1.98.0, then run the build script:

```bash
rustup toolchain install 1.99.0 --profile minimal --target wasm32v1-none
rustup toolchain install 1.98.0 --profile minimal
RUSTUP_TOOLCHAIN=1.98.0 cargo install --locked stellar-cli --version 28.1.0
crates/stellar-agent-smart-account/vendor/multicall-router/v0.1.0/build.sh
```

The script refuses a `stellar` whose first `--version` line is not
`stellar 28.1.0 (c0f4d0da891bbf214c08b8c5035ae6db80e9a3bd)`. It builds a copy
of the tracked source with `RUSTUP_TOOLCHAIN=1.99.0` and
`stellar contract build --locked`, and copies the Wasm into the vendor
directory. It prints the rustc, stellar-cli, and soroban-sdk versions, the
optimizer state and version, and the SHA-256. When the digest changes, update
`REFERENCE.md` in the vendor directory, the `multicall_router.wasm` row of
`WASM_PINS` in the crate's `build.rs`, and `MULTICALL_WASM_SHA256` in
`src/multicall.rs` together.

A registry entry with another digest fails lookup, and `register-multicall`
refuses to replace it. Remove it with `smart-account unregister-multicall` on
its normal path, without `--force`. Then register the address of a router
deployed from the new Wasm with the new digest.

## Vendored Wasm rebuild

The smart-account crate vendors the contract Wasm files that the wallet uploads
or recognizes under `crates/stellar-agent-smart-account/vendor/`.
Each rebuildable file has a record naming its source, toolchain, stellar-cli
binary, build command, and digest.

### What the workflow proves

The `vendored-wasm` workflow (`.github/workflows/vendored-wasm.yml`) runs
`.github/scripts/rebuild-vendored-wasm.sh`, which holds the manifest of
rebuildable files, the exception list, and every pinned version. Tag runs
happen inside the release through its local reusable workflow call. Crate
publication verifies that Release run's evidence for the tag and commit.

- The tree check runs on pull requests to `main`, pushes to `main`, tags, crate
  publication, twice a week, and on dispatch. It fails unless every tracked Wasm file is a
  manifest file, an exception, or out of scope. Each vendored file must equal
  its record and, where one exists, its `WASM_PINS` row in `build.rs`. Every
  `include_bytes!` or `include_str!` in the crate's `src/` must name one string
  literal that resolves to a vendored file. In every other crate's `src/`, each
  include of a `.wasm` file must resolve to a vendored file too.
- The tree check constrains source spellings in the crate's `src/` as defense
  in depth. It refuses negated `cfg` predicates other than `unix` and `windows`,
  `cfg!`, `include!`, `#[path]`, renamed `cfg` or `include` imports, and
  non-ASCII code text. It also refuses `cfg_attr` applying `cfg`, `cfg_attr`,
  or `path`, and negated `cfg_attr` applying attributes other than lint levels.
  It refuses `macro_use`, including under `cfg_attr`, and `macro_rules!`
  definitions outside its known list. That list pins the function-local
  `early_err` in `managers/credentials.rs` by name, owner function, and body.
  It refuses macro metavariables in attributes and the token sequences
  `$name!`, `#$name`, and `#!$name`.
  Definition files and their module-chain files cannot carry inner `cfg` or
  `cfg_attr` attributes. Watched definitions and module declarations occur
  exactly once, unindented, at the top level of their file, with only their
  permitted configuration attributes.
  Watched definitions need literal initializers. Verifier entries need literal
  hashes and `VerifierAuditStatus::<Variant>`, with literal string fields for a
  variant that has them.
  The fixture occurs once under its own permitted attribute.
  Raw identifiers count as their names. Spellings outside the self-test corpus
  may pass; the identity tests bind values in the builds they run.
  Glob-import shadowing inside a consumer is a spelling the lexical check
  does not see; compiled dry runs catch it on the dry-run path of the public
  deployment wrappers, in the builds they run.
- When a change touches `vendor/`, `build.rs`, `contracts/`, the two scripts,
  or the workflow, and on every tag, scheduled, or dispatched run, two macOS
  jobs provide the pinned stellar-cli binaries. The stellar-cli caches restore
  on pull request, `main`, scheduled, and dispatched runs. Only push and
  schedule runs save missing entries. A tag run builds both binaries from
  source. Each job packs its install
  root as a tar artifact to preserve executable permissions. The `rebuild` job
  reads those artifacts from the same run and uses no cache. It rebuilds every
  manifest file from its pinned source with its pinned toolchain and fails
  unless the rebuilt bytes equal the vendored file.
  When a rebuild is needed, `macos-portability` runs after `check`, in parallel
  with the stellar-cli jobs and `rebuild`. The rebuild waits for both CLI jobs.
  Portability has a 60-minute timeout on `macos-26` and uses no cache.
  It runs the rebuild script's self-test with `/bin/bash` for Bash 3.2 and BSD tools, using the
  default shell and no workflow, job, or step environment overrides.
- The unit tests in `src/vendored_wasm_tests.rs` and the integration target
  `tests/vendored_wasm_release_cfg.rs` bind the table, embedded constants,
  digest constants, and three allowlists to vendored files. The integration
  target also binds the production audit statuses and the dry run of every
  public deployment wrapper.
  Both paths are relative to `crates/stellar-agent-smart-account/`.
  The integration target links the library compiled without `cfg(test)`.
  Its `test-helpers` and `deploy-cli` assertions run when those features are
  enabled. These commands exercise positive identity and fixture-presence checks.
  The `ci.yml` test shards retain both feature selections.
- The exception list is empty, so the `rebuild` job rebuilds every vendored
  file. An exception is a vendored file that no pinned source rebuilds; the
  tree check holds its bytes at one frozen digest.

The `vendored-wasm` job passes every job result to one gate command.
Rebuild, macOS portability, and both CLI jobs must succeed when a rebuild is
needed and must be skipped otherwise. Every gate message names the portability
result. On a tag run the gate requires a rebuild.
Apple signing and notarization, hashing, cosign signing, provenance, and
publication wait for the rebuild and portability checks of the tagged commit.
Crate publication checks that run's latest successful attempt,
published signatures, provenance bound to the run, tag and commit, and the
tagged tree offline. Its `release-evidence` job compiles nothing and runs
even with `verify_only=true`.

The `publish-release-evidence` invariant accepts that job's steps only when they
equal `PUBLISH_EVIDENCE_TEMPLATE` in `.github/scripts/check-workflow-invariants.py`.
The count, order, keys, and values must match exactly.
Run blocks split on newline characters, trim spaces and tabs, and drop empty
lines. Carriage returns, Unicode line separators, and no-break spaces differ
from the template. Comments remain part of the comparison.
Any other step, key, environment entry, comment, or run line fails.
The report names the first differing step and field.
Change the job and its template in the same commit.
Job settings and credential expressions have separate checks.
The step template does not pin inherited defaults or noncredential workflow
environment variables.
Job `defaults`, `strategy`, `container`, and `services` are unpinned.
Trimming and dropping empty lines ignores `\` continuations.
The `apt-bounds` check joins lines after an inline comment ending in `\`.
The template does not judge the contents of pinned scripts, action behavior,
downloaded artifacts, or runtime GitHub evidence.
Runtime checks validate the artifacts and evidence.

Every workflow package installation calls `install-packages.sh` with a five-minute step limit.
Each root-owned timeout bounds update and install together to 120 seconds, with a five-second termination grace.
The helper makes at most two attempts and waits five seconds between failures.
Each apt call retains three retries and 30-second HTTP and HTTPS timeouts.
An update failure prevents installation. Success ends retries; exhaustion names
the `package mirror wait`, attempt count, and last status.
Platform-keyring merges libudev, pkg-config, gnome-keyring, and dbus in one call.
Each legacy testnet acceptance job also includes libnss3-tools. Provider
and platform builds install only libudev-dev and pkg-config. Provider execution
installs no packages; protected platform execution installs gnome-keyring and dbus.
Publish uses the helper from its `wf` checkout. The invariant rejects direct apt-get calls in every workflow extension.

`check-production-surface.py` builds core and smart-account libraries together,
with locked dependencies, no default features, and helper-owned dev debug level zero.
It selects both rlibs and dependency directories from that invocation's Cargo JSON.
It rejects test profiles, foreign package identities, helper-enabled features,
and missing or ambiguous artifacts, including on warm-cache builds.
An external metadata-only library consumer const-checks every verifier hash against the test fixture.
A second consumer must fail with E0432 at the exact `write_for_test` import.
Successful writer compilation or any unrelated compiler failure fails the proof.
Diagnostic and writer paths resolve symlinks before matching.
Temporary consumers under `target/tmp/production-surface/` are removed on success or failure.
Neither consumer links or executes. Reproduce the proof with:

```sh
CARGO_NET_OFFLINE=true python3 .github/scripts/check-production-surface.py
```

The release rehearsal runs the optimized Wasm identity and deployment security
probes on its Linux x86_64 build, immediately after building the binaries.
A failed probe fails the build job. The `rehearsal-security-probes` invariant
requires exactly one probe step on the x86_64 Linux leg, with the exact
`cargo test --release` command and filters below, and no failure suppression.
CI adds `--locked` and `--target x86_64-unknown-linux-gnu`.
It captures both output streams with pipefail and validates the named library
and integration results. Every original filter family must contain a passed test
in its own target, including weighted and unweighted threshold filters separately.
Each result must report a positive passed count and zero failed tests.
The checker reads UTF-8 logs and accepts passing `should panic` test lines.
Library results require a `Running unittests src/lib.rs` header.
The `windows-storage` job uses `check-test-results.py` for identity,
audit-log, persistence, and MPP. The `windows-libraries` job uses it for
smart-account and the MCP rule tools. `windows-storage` checks the DPAPI
command with grep. `windows-console` checks four console commands with grep and test, two per
feature state. Each compile step precedes its timed execution and result
check in the same job.
Its checker uses pinned Python 3.13 and normalizes ANSI color and Windows paths.
Duplicate, missing, foreign, malformed, zero-test, or extra results fail.
The probe, job, and workflow environments leave `CARGO_BUILD_JOBS`, `RUSTFLAGS`,
`CARGO_ENCODED_RUSTFLAGS`, and every `CARGO_PROFILE_*` variable unset.
Earlier build steps cannot write these variables to `$GITHUB_ENV`.
The checker identifies probes by name or a normalized `cargo test` command
naming `vendored_wasm_release_cfg`; comments and blank lines do not count.
The Linux guard also accepts the `${{ ... }}` expression wrapper.
Reproduce the identity and deployment gates locally with:

```sh
CARGO_BUILD_JOBS=6 cargo test -p stellar-agent-smart-account \
  --features test-helpers,deploy-cli
CARGO_BUILD_JOBS=6 cargo test -p stellar-agent-smart-account \
  --test vendored_wasm_release_cfg
set -euo pipefail
CARGO_BUILD_JOBS=6 cargo test --release -p stellar-agent-smart-account \
  --features test-helpers,deploy-cli --lib --test vendored_wasm_release_cfg -- \
  vendored_wasm_tests deployment::deploy::tests:: \
  vendored_table_entries embedded_wasm_constants digest_constants \
  verifier_allowlist_ threshold_policy_hashes weighted_threshold_policy_hashes \
  deploy_smart_account_dry_run deploy_webauthn_verifier_dry_run \
  deploy_ed25519_verifier_dry_run deploy_spending_limit_policy_dry_run \
  deploy_timelock_controller_dry_run deploy_policy_dry_run 2>&1 | tee optimized-tests.log
python3 .github/scripts/check-test-results.py optimized-tests.log --results 2 --expect stellar_agent_smart_account=lib --expect vendored_wasm_release_cfg=test:vendored_wasm_release_cfg --require-prefix stellar_agent_smart_account=lib=vendored_wasm_tests:: --require-prefix stellar_agent_smart_account=lib=deployment::deploy::tests:: --require-prefix vendored_wasm_release_cfg=test:vendored_wasm_release_cfg=vendored_table_entries --require-prefix vendored_wasm_release_cfg=test:vendored_wasm_release_cfg=embedded_wasm_constants --require-prefix vendored_wasm_release_cfg=test:vendored_wasm_release_cfg=digest_constants --require-prefix vendored_wasm_release_cfg=test:vendored_wasm_release_cfg=verifier_allowlist_ --require-prefix vendored_wasm_release_cfg=test:vendored_wasm_release_cfg=threshold_policy_hashes --require-prefix vendored_wasm_release_cfg=test:vendored_wasm_release_cfg=weighted_threshold_policy_hashes --require-prefix vendored_wasm_release_cfg=test:vendored_wasm_release_cfg=deploy_smart_account_dry_run --require-prefix vendored_wasm_release_cfg=test:vendored_wasm_release_cfg=deploy_webauthn_verifier_dry_run --require-prefix vendored_wasm_release_cfg=test:vendored_wasm_release_cfg=deploy_ed25519_verifier_dry_run --require-prefix vendored_wasm_release_cfg=test:vendored_wasm_release_cfg=deploy_spending_limit_policy_dry_run --require-prefix vendored_wasm_release_cfg=test:vendored_wasm_release_cfg=deploy_timelock_controller_dry_run --require-prefix vendored_wasm_release_cfg=test:vendored_wasm_release_cfg=deploy_policy_dry_run
```

### Run the rebuild locally

Use a work directory outside any directory whose parents hold a
`.cargo/config.toml`, since cargo reads every parent's config and the script
refuses one. A temporary directory works. The script also refuses `RUSTFLAGS`,
`RUSTC_WRAPPER`, `CARGO_PROFILE_*`, and the other variables that change what
rustc compiles, and a cargo home with a config file or whitespace in its path.

```bash
W=$(mktemp -d)
# The subshell stops at the first failing command.
(
set -euo pipefail

# The pinned toolchains, and the host toolchains of the two stellar-cli builds.
/bin/bash .github/scripts/rebuild-vendored-wasm.sh --list-toolchains >"$W/toolchains"
while read -r toolchain target; do
  rustup toolchain install "$toolchain" --profile minimal --target "$target"
done <"$W/toolchains"

# stellar-cli 25.2.0 from a git archive of its tag, built outside any git work
# tree, so its cliver meta entry carries no revision. The tag must resolve to
# the pinned commit before anything is archived or built.
git init -q "$W/stellar-cli-git"
git -C "$W/stellar-cli-git" fetch --depth 1 --no-tags \
  https://github.com/stellar/stellar-cli.git '+refs/tags/v25.2.0:refs/tags/v25.2.0'
commit=$(git -C "$W/stellar-cli-git" rev-parse 'v25.2.0^{commit}')
if [ "$commit" != 28484880988199233a7e8e87c97cb12dac323cb3 ]; then
  echo "tag v25.2.0 resolves to $commit, not 28484880988199233a7e8e87c97cb12dac323cb3" >&2
  exit 1
fi
mkdir "$W/stellar-cli-export"
git -C "$W/stellar-cli-git" archive v25.2.0 | tar -x -C "$W/stellar-cli-export"
(cd "$W/stellar-cli-export" && GIT_CEILING_DIRECTORIES="$W" RUSTUP_TOOLCHAIN=1.94.0 \
  CARGO_TARGET_DIR="$W/target-25" cargo install --locked --path cmd/stellar-cli --root "$W/stellar-cli-25")

# stellar-cli 28.1.0 from crates.io.
(cd "$W" && RUSTUP_TOOLCHAIN=1.98.0 CARGO_TARGET_DIR="$W/target-28" \
  cargo install --locked stellar-cli --version 28.1.0 --root "$W/stellar-cli-28")
rm -rf "$W/target-25" "$W/target-28"

# The OpenZeppelin tags.
git init -q "$W/oz"
git -C "$W/oz" fetch --depth 1 --no-tags https://github.com/OpenZeppelin/stellar-contracts.git \
  '+refs/tags/v0.7.2:refs/tags/v0.7.2' '+refs/tags/v0.7.1:refs/tags/v0.7.1'

# The rebuild, with a fresh and empty cargo home.
mkdir "$W/cargo-home"
CARGO_HOME="$W/cargo-home" /bin/bash .github/scripts/rebuild-vendored-wasm.sh \
  --repo-root . --oz-clone "$W/oz" \
  --stellar-25 "$W/stellar-cli-25/bin/stellar" --stellar-28 "$W/stellar-cli-28/bin/stellar" \
  --work "$W/work"
)
```

The script prints one table row per vendored file and exits 0 only when every
row matches. A row's `cmp` column reads `MISMATCH` when the rebuilt bytes
differ; the row then also prints the vendored file's sha256 and size. The
offline checks alone run with `--check-tree --repo-root .`.

`.github/scripts/test-rebuild-vendored-wasm.sh` tests the script with stub
builders, a stub `rustc`, and a stub `git`. It runs every git command with no
global or system configuration and a placeholder identity, and sets
`CARGO_HOME` to an empty scratch directory, so the host's settings never reach
its cases.

The self-test's `--mutations` mode runs 28 controls. Each control compares the original
checker with a one-string mutant using scratch fixtures. Some controls reuse
a fixture; full rebuild controls use separate scratch repositories.
The replacement must match exactly once. Each control checks exit codes and
the relevant diagnostics, table columns, or command environment on each side.
A control passes only when it observes the declared change. Run all controls with
`bash .github/scripts/test-rebuild-vendored-wasm.sh --mutations`, or one with
`--mutations <control>`. An unknown or empty name prints the list and exits 2. The full
mode runs each control in its own process and, on failure, names every failed
control before exiting 1. The `vendored-wasm` workflow runs the full control set
in its own step.

| Control | Clause under test | Fixture result |
| --- | --- | --- |
| `row_output_deletion` | Each row deletes its build output before writing | Stale output masks a missing build |
| `rustup_auto_install` | `--exec` sets `RUSTUP_AUTO_INSTALL=0` | The command loses that variable |
| `refused_rustflags` | `^(RUSTFLAGS\|` | `RUSTFLAGS` is no longer refused |
| `refused_cargo_encoded_rustflags` | `\|CARGO_ENCODED_RUSTFLAGS` | That variable is no longer refused |
| `refused_cargo_build_rustflags` | `\|CARGO_BUILD_RUSTFLAGS` | That variable is no longer refused |
| `refused_target_rustflags` | `\|TARGET_[^=]*_RUSTFLAGS` | Target flags are no longer refused |
| `refused_cargo_target_rustflags` | `\|CARGO_TARGET_[^=]*_RUSTFLAGS` | Target flags are no longer refused |
| `refused_rustc` | `\|RUSTC\|` | `RUSTC` is no longer refused |
| `refused_rustc_wrapper` | `\|RUSTC_WRAPPER\|` | `RUSTC_WRAPPER` is no longer refused |
| `refused_rustc_workspace_wrapper` | `\|RUSTC_WORKSPACE_WRAPPER\|` | That wrapper is no longer refused |
| `refused_cargo_build_rustc` | `\|CARGO_BUILD_RUSTC[^=]*\|` | Build rustc overrides are no longer refused |
| `refused_cargo_profile` | `\|CARGO_PROFILE_[^=]*` | Profile overrides are no longer refused |
| `vendored_digest` | End-of-run comparison of vendored digests | The vendored-file failure disappears |
| `gate_cli25_success` | The Stellar CLI 25 success predicate in `--gate` | A failed job no longer fails the gate |
| `gate_portability_success` | Portability must succeed when a rebuild is needed | Canceled portability passes the gate |
| `gate_portability_skipped` | Portability must be skipped when no rebuild is needed | Successful portability passes the gate |
| `gate_unknown_ref_type` | Unknown ref-type rejection | An unknown ref type passes the gate |
| `gate_tag_rebuild` | A tag must rebuild | A skipped rebuild passes the gate |
| `rebuild_needed_event` | Only pull requests and pushes compare commits | Another event reports `false` |
| `rebuild_needed_no_renames` | `--rebuild-needed` disables rename detection | A rename reports `false` |
| `non_literal_includes` | The smart-account include argument check | A non-literal include passes |
| `initializer_direct_value` | Direct-value check for watched initializers | An identifier initializer passes |
| `known_macro_name` | Added macros are matched by name | A renamed macro passes |
| `known_macro_file` | Added macros are matched by file | A macro in another file passes |
| `known_macro_body` | Known macro bodies are compared | A changed body passes |
| `known_macro_owner_scope` | A known macro must end inside its owner | A file-scope macro passes |
| `inner_cfg` | Inner cfg attributes are rejected in watched files | An inner attribute passes |
| `literal_audit_status` | Audit statuses use literal fields | An identifier status passes |

### Add or re-vendor a file

Adding a vendored file takes, in one change:

- its manifest row in `.github/scripts/rebuild-vendored-wasm.sh`;
- its record and `build.sh` beside the file;
- its `WASM_PINS` row in `build.rs` when the crate embeds it;
- its entries in the `VENDORED` tables of `src/vendored_wasm_tests.rs` and
  `tests/vendored_wasm_release_cfg.rs`.

A constant or allowlist entry pinned to the file also takes its assertion in
both `src/vendored_wasm_tests.rs` and `tests/vendored_wasm_release_cfg.rs`,
plus its entry in the script's `DEFINITIONS` list. A new toolchain or target
needs no workflow change: the `rebuild` job installs every pair that
`--list-toolchains` prints.

Each `build.sh` re-vendors its file through the script's `--exec` mode, with the
same refusals and environment allowlist as the workflow. When the printed digest
differs from the committed one, update the file's record, its `WASM_PINS` row,
and every constant and allowlist entry that pins it in the same change.

### Limits and maintainer actions

- The `vendored-wasm` job blocks a merge only when it is a required check, and
  the identity tests block only when the `ci.yml` test shards and the `test-extra` job are required.
  With a merge queue, the workflow needs a `merge_group` trigger.
- A pull request that changes the script or the workflow together with the
  bytes passes. So does one that points an embedded constant at another
  vendored file and edits both identity-test mappings to match. Review of
  `vendor/`, `.github/`, `src/vendored_wasm_tests.rs`, and
  `tests/vendored_wasm_release_cfg.rs`: `.github/CODEOWNERS` routes these paths
  to an owner. A blocking review needs a ruleset that requires code-owner
  review, which is a repository setting.
- The tree check lexes the smart-account source for its attribute rules.
  A workspace dependency can export a macro that expands in this crate.
  The integration test checks the resulting compiled value for each mapped
  constant and allowlist, including values produced by dependency macros.
  The identity tests also bind the public deployment wrappers.
  Crate-internal consumers with test-only imports remain outside those assertions.
- Dev-dependency feature unification can enable features in the integration
  build. Feature sets and other build settings that differ from the tested
  builds remain a residual. Review must check those configuration changes.
- Wasm bytes can reach the binary without a tracked Wasm file or an include
  that the tree check sees. Such bytes can come from a byte-array or
  encoded-string literal, from a tracked file without the Wasm magic that the
  build decodes, or from a file that a build script writes to `OUT_DIR`. Each is
  a visible code change.
- For the in-tree sources (`contracts/cap85-beacon/` and
  `contracts/multicall-router/`), the rebuild proves the bytes match the
  committed source; review of the source diff remains the defense. A
  compromise of an upstream source at its pinned commit is outside this check.
- On runs other than tag runs, two checks test a cached
  stellar-cli binary: its version line and the byte comparison of its output.
  A binary that writes the vendored bytes whatever its input passes both.
  Every workflow of a branch shares the cache. Code that runs in any job on
  `main` can therefore create an entry under a key that does not exist yet,
  such as after an eviction or a recipe revision bump. An existing entry never
  changes. Delete the stellar-cli cache entries after any suspected compromise
  of a workflow run on `main`, and after reverting a change to the workflow or
  the scripts.
- Cache saves serve future runs that restore the cache. The current rebuild
  consumes the install-root artifacts produced by its own stellar-cli jobs.
  Tag runs build both binaries from source. They gate
  Apple signing and notarization, hashing, cosign signing, provenance, and
  release and crate publication.
- The release rehearsal runs the release-profile probes on its x86_64 Linux
  build. The deploy's digest check runs in every profile; review and these
  probes keep it out of a `debug_assertions` gate. The rehearsal also checks
  the integration target against the library compiled in the release profile.
  Use the local `cargo test --release` command above to reproduce these probes.
- GitHub disables scheduled runs of a public repository after 60 days without
  repository activity.
- The first workflow run proves what a local run cannot: the runner image's C++
  compiler for the optimizer that stellar-cli 28.1.0 bundles, the runner's own
  toolchain installs, and the cold timing. A cold run builds both stellar-cli
  binaries and takes roughly an hour.
- Outside this check: `crates/stellar-agent-sep48/tests/fixtures/sep41_token.wasm`
  (a test fixture), the simplewebauthn browser bundle (pinned beside it in
  `stellar-agent-webauthn-bridge`), and the on-chain digests of third-party
  contracts in `stellar-agent-defindex/src/pins.rs` and
  `stellar-agent-dex/src/pins.rs`, which have no vendored bytes.

## Review process

[Review process](../../CONTRIBUTING.md#review-process) in `CONTRIBUTING.md`
defines the review depth for each kind of change. The second review pass uses
the full [review checklist](review-checklist.md). Review repeats until a pass
ends with no blocking findings.

A release that ships the `mainnet-write` build also gets the signing-authority
and approval-flow reviews that
[Mainnet release reviews](review-checklist.md#mainnet-release-reviews)
describes. The [keychain measurement](keychain-measurement.md) records the
macOS keychain dialogs that the signed binaries raise.

See [../../CONTRIBUTING.md](../../CONTRIBUTING.md) for the contribution workflow.

## Licenses

`cargo deny check` enforces a permissive-only license allow-list, configured in
`deny.toml`. Accepted licenses are `MIT`, `Apache-2.0`, `BSD-3-Clause`,
`BSD-2-Clause`, `CC0-1.0`, `Unicode-3.0`, `Zlib`, `ISC`, `CDLA-Permissive-2.0`,
`MPL-2.0`, and `Apache-2.0 WITH LLVM-exception`. One narrowly scoped per-crate
exception allows `LGPL-3.0-or-later` for `nacl`, a wasm32-only transitive of
`stellar-baselib` that is never compiled into the native binaries this project
builds. The advisories section denies yanked crates and active security
advisories. `deny.toml` ignores three advisories, each with its rationale:
RUSTSEC-2024-0436 on `paste`, RUSTSEC-2026-0387 on `crypto-bigint`, and
RUSTSEC-2026-0543 on `chrono`. The lockfile
resolves `zip` 9.5.1, and `deny.toml` accepts no advisory on `zip`. Unknown
registries and unknown git sources are denied.

### Feature discipline and release markers

Prepare the locked dependencies online when the Cargo cache needs them:

```bash
cargo fetch --locked
```

Run the checks with the populated cache:

```bash
python3 .github/scripts/check-feature-discipline.py
python3 .github/scripts/test-check-feature-discipline.py --mutations
bash .github/scripts/test-check-binary-marker.sh
bash .github/scripts/test-release-checks.sh
python3 .github/scripts/test-check-provenance.py --mutations
bash .github/scripts/release/check-host.sh
```

The checker reads metadata and Cargo trees with `--locked --offline`.
Preflight runs it without fetching. A cold or incomplete cache fails visibly;
populate the cache with the explicit preparation command above before retrying.
The reviewed rehearsal probe invocation has five matrix rows because the
inventory ignores step conditions, including the probe's Linux x86_64 guard.
Each resolving inventory row uses its explicit target, or the runner's
triple from `RUNNER_TARGETS` in the checker:

| Runner | Implicit target |
|---|---|
| `ubuntu-24.04` | `x86_64-unknown-linux-gnu` |
| `ubuntu-24.04-arm` | `aarch64-unknown-linux-gnu` |
| `windows-2025` | `x86_64-pc-windows-msvc` |
| `macos-26` | `aarch64-apple-darwin` |

Unknown runners and unresolved hosts fail. The release and rehearsal recipe
resolves each of its five target triples. The Linux feature-discipline job
runs every query; foreign-target resolution needs no target compiler.
The query cache includes the target, selection, features, and dependency edges.
`cargo tree --target` filters a target-specific build-dependency table by the
host that runs the checker, not by the queried triple: on an Apple silicon
host, the Windows and Linux queries of a fixture omit its `cfg(windows)` and
`cfg(target_os = "linux")` build dependencies and list its
`cfg(target_os = "macos")` one.

Workspace queries keep feature unification. Each selected binary gets a root
view of that resolution, including Cargo's deduplicated subtree references.
A binary outside the command's package or binary selection reports `not selected`.
Integration-test and benchmark selections include their package binaries.
Feature-off checks refuse `mainnet-write` on any resolved package.
Feature-on checks require each selected binary's positive-control closure.
Missing roots and unknown Cargo tree output fail.

Each error message names its rule:

- D1: the `mainnet-write` declarations and the `default = ["mainnet-write"]`
  of `stellar-agent-cli` and `stellar-agent-mcp` that the checker pins hold,
  and no other feature, no other `default`, and no normal dependency
  declaration reaches `mainnet-write`. Both packages keep that default: the
  CLI package builds the executable, and the MCP library's default serves
  its direct dependents.
- D2: no dev or build dependency declaration requests a feature that reaches
  `mainnet-write`. A declaration that keeps the default of the CLI or MCP
  package reaches it, so each one, the MCP self dev-dependency included, sets
  `default-features = false`.
- D3: every cargo and cross call of the workflows and of the scripts they name
  matches the reviewed inventory in the checker, and each resolved graph has
  `mainnet-write` in the state its record relies on. The only executable
  target of the queried packages is `stellar-agent` of the CLI package, and
  the metadata must list exactly that one; its graph view includes the MCP
  closure. The paired CLI and MCP prebuild and the isolated CLI build of the
  testnet driver each have one reviewed record per share and feature state.
  The isolated build's function, call count, and feature lists are pinned. The
  separate provider target has two build-only records, one per feature state,
  selected from share 2/2; it is not the paired CLI/MCP prebuild.
  Nextest `run` resolves dev-dependencies; each shard matrix expands into three
  invocations. Accepted flags are `--workspace`, `--no-default-features`,
  `--features`, `--partition count:1/3` (or 2/3 or 3/3), and `--profile ci`.
  Both partition and profile are required. Other modes and unknown flags fail.
  Instrumented nextest (`cargo llvm-cov nextest`) also resolves
  dev-dependencies. It accepts `--workspace`, `--no-default-features`,
  `--features`, `--profile ci`, `--json`, `--summary-only`, and
  `--output-path`; the CI profile is required, and a partition, a test filter,
  and every other flag fail. The `run`, `test`, `report`, `clean`, and
  `show-env` modes of `cargo llvm-cov` fail.
  A record relies on the
  feature when its feature list names `mainnet-write`, or when it keeps the
  default features and selects the workspace, the CLI package, or the MCP
  package. A
  `--config` word anywhere in a call, a `+toolchain` word after `cargo` or
  `cross`, and an option before the subcommand other than `-V`, `--version`,
  `-v`, `-vv`, `--verbose`, `-q`, `--quiet`, `--locked`, `--frozen`,
  `--offline`, and `--color` fail. The subcommand is the first word after
  those options, and a `$` left in it or in a word before it fails. The
  scanner reads
  spaces and tabs as the only blanks, and a physical line ends at a line
  feed. It reads a heredoc only when its delimiter, after `<<` and at most
  one space, is an identifier, an ASCII letter or underscore followed by
  ASCII letters, digits, or underscores, alone or in one pair of single or
  double quotes. It ends the body at the first line that equals the
  delimiter. Any other text after `<<` fails the check, and so does a body
  line of an unquoted heredoc that ends in a backslash, because the shell
  joins it with the next line. A here-string whose text runs cargo passes
  only when the command word of its segment, and of each command a pipe
  after it feeds, is a bare word that names no interpreter or command
  runner. A command substitution keeps its own pipeline. An interpreter
  outside the scanner's table, such as `busybox sh`, reads a here-string
  unseen. The scanner counts every unquoted parenthesis inside a command
  substitution, so a `)` that the shell reads as the end of a `case` pattern
  or as part of a parameter-expansion value ends the substitution early in
  the scanner's reading. The rest of the substitution is then read as outer
  text, where a `;` ends the here-string's pipeline, so the scanner admits
  `cat <<< 'cargo build' $(case x in x) true;; esac) | sh` and
  `cat <<< 'cargo build' $( : ${v:-)}; true) | sh`.
- D4: no build script, including a `build.rs` outside workspace metadata,
  emits a feature cfg, and every line it prints is a
  string literal or a formatted line whose placeholders are `{}` or `{name}`
  and whose arguments are plain string literals or form a statement reviewed
  in the checker.
- D5: the tree holds no cargo configuration file.
- D6: `Cross.toml` holds only a digest-pinned cross-rs aarch64 image and the
  two pre-build commands.
- D7: no workflow, composite action, or named script sets a variable that
  injects compiler flags, compiler wrappers, or features. A text is a script
  file, or a string of a workflow or action after YAML decoding, and its
  physical lines end at line feeds. A text names the environment file when
  it holds `GITHUB_ENV` in any case. In such a text, every line other than a
  comment, a line whose first character after spaces and tabs is `#`, must
  hold an even number of `"` and an even number of `'`, and no line that
  holds `GITHUB_ENV` may follow a line that ends in a backslash or a
  backtick, because the shell joins the two. Each line that holds
  `GITHUB_ENV`, a comment included, must then be one of two writes of one
  `NAME=VALUE` entry. The check ignores spaces and tabs at both ends of the
  line and requires one or more spaces or tabs between its words. The first
  write is `echo` with one argument, bare or in double quotes, then `>>`,
  then one of `$GITHUB_ENV`, `"$GITHUB_ENV"`, `${GITHUB_ENV}`, and
  `"${GITHUB_ENV}"`. The second is `Add-Content` with `$env:GITHUB_ENV`, or
  with `-Path $env:GITHUB_ENV -Value`, and one value in single or double
  quotes. `echo`, `Add-Content`, `-Path`, `-Value`, and
  `$env:GITHUB_ENV` must appear in exactly this case. NAME is an ASCII
  letter or underscore followed by ASCII letters, digits, or underscores.
  The value holds ASCII letters, digits, and `_./:@+-`, plus `$NAME` and
  `${NAME}` references in the `echo` form and backslashes in the
  `Add-Content` form. Every other line that names the file fails the
  check, including `printf`, `tee`, `Set-Content`, multiline entries, options
  other than `-Path` and `-Value`, arrays, and reads. In a named Python
  script no line may hold `GITHUB_ENV` in any case, apart from the two
  workflow invariants files. These read environment-file writes for the
  `release-toolchain` and `rehearsal-security-probes` rules.
  The scanner does not read the value of a referenced variable: a
  variable whose value holds a line break, or backslashes under a shell
  whose `echo` expands them, writes more than one entry. The `echo` form
  admits references because the toolchain pins need them. A function or
  alias defined earlier in the text that redefines `echo` or `Add-Content`
  changes what a shape line writes. Escaped quotes keep the raw counts even
  while an argument spans lines, as after `printf "\"`. A shape line inside a
  heredoc body or a PowerShell block comment is data and writes nothing. A
  write that reaches the file without spelling `GITHUB_ENV`, through another
  variable or a path found at run time, is outside the scan.
  Rustflags and rustdocflags inputs that contain `--cfg` also fail.
  The invocation inventory refuses a compiler argument that passes `--cfg`.
- D8: no workflow, named script, or this guide enables every feature.
- D9: `feature-on-clippy`, `feature-on-doc`, `feature-on-test`,
  and `feature-on-test-extra` in CI, and
  `coverage-on` in coverage, may name `mainnet-write` in feature lists. The testnet driver's resolved suite lists
  and exact isolated on-state build run in its two legacy acceptance jobs. The
  separate `provider-build` and `platform-build` jobs permit only their reviewed
  build entries and exact target commands; credentialed execution activates no
  feature. The platform integration-only no-run invocation also builds its
  matching non-test CLI executable.
  Release-shaped builds activate the feature through the binary defaults.
- D10: the feature list of `ci.yml` and the list in this guide equal the
  declared features except `default` and `mainnet-write`.
- D11: the release, publish, and rehearsal workflows expect the marker on.
- D12: the marker literal appears in `crates/` only in the two cfg arms of the
  core crate.
- D13: every declared feature belongs to exactly one of the product and test
  sets in the checker. Product features reach no workspace test feature and
  activate no optional dependency on a test package. Non-optional normal and
  build dependencies request no test feature and name no test package.
- D14: every development graph enables storage isolation on the protected
  storage crates, no build dependency reaches a storage crate, and live
  platform-keyring tests run only in acceptance.
- D15: a lexical guard keeps storage constructors, storage dependency renames,
  and live acceptance entry points inside their permitted files.

Release builds refuse compiler overrides and cargo configuration files
through the checker's `--env-guard` mode, which `build.sh` runs on its own
checkout. `check-binary-marker.sh <binary> <on|off> <expected-line-1>` checks
the exact name and version on line 1, removing a trailing carriage return.
It also checks line 2, the embedded expected marker, and the absence of the
opposite marker and test-override literals.

The [release provenance boundary](releasing.md#feature-state-checks) combines
statement-content validation, workflow guards and resolved graphs, and packaged
binary markers. Package and registry-install rows retain marker evidence;
their packaged or registry source graphs are outside this check.

`check-host.sh` builds the release executable for the host target through
`build.sh`, which copies it to `stellar-agent-mcp`, compares the two files and
checks both names, workspace versions, and markers. It then builds the CLI package alone with
`cargo build --locked -p stellar-agent-cli`, copies the debug executable to
`target/tmp/host-alias/stellar-agent-mcp`, compares the bytes and checks the
name, workspace version, and marker under both names.
The preflight row `release-shape` runs it.
It installs nothing, and it stops in these cases:

- On Linux without libudev, it prints the install command and exits 2. The
  preflight row reports itself unavailable with that command.
- The environment guard of `build.sh` refuses a cargo configuration file in
  `CARGO_HOME`, in the checkout, or in one of its parent directories, and a
  compiler variable such as `RUSTC_WRAPPER`.
- On an aarch64 Linux host, the host target is the cross target, so
  `build.sh` builds through `cross`, which needs `cross` and a container
  engine.

The release rehearsal checks both executable names from every packed archive on a
native runner, including Rosetta for the Intel macOS archive. Its Linux x86_64
build also runs the optimized Wasm identity and deployment security probes above.
Its crate job packages with the publish toolchain and checks fresh package-verification
outputs. Dispatch acceptance defaults to `mainnet_write=true`; the local driver
defaults to off, and schedules alternate at Monday 00:00 UTC.
The driver passes `--no-default-features` to every suite. `MAINNET_WRITE=on` adds the
feature to each suite whose crate declares it.

#### Consolidation inventory

`check-consolidation.py` keeps the `mainnet-write` gates of the workspace
from growing. `feature-gates.toml` records the measured gate count of every
member per class: `positive`, `negative`, `mixed`, `cfg_attr`, `cfg_macro`,
`required_features`, and `doctest`. Its `unassigned` count holds the
production sites that no owner row, retained row or moved destination covers.
`consolidation-donors.toml` records the baseline commit, the change keys
with their dependencies, the landed keys, the donor rows, and the
source-scanning suites.
Keep `landed` as a sorted TOML array with one key per line and a trailing
comma, so independent additions can merge on separate lines.

```bash
python3 .github/scripts/check-consolidation.py tree
python3 .github/scripts/check-consolidation.py base origin/next
python3 .github/scripts/test-check-consolidation.py --mutations
```

`tree` checks the working tree: recorded counts equal measured counts, each
owner span lies in its baseline file and covers a gate site there, and no
unrecognized use of the feature exists. Once `adapter-removal-donor-closure`
lands, every `unassigned` count must be 0. `base` also checks every
first-parent pair from the merge base to `HEAD`, then `HEAD` against a dirty
tree. In a pair, no count except `doctest` rises. The pair rules cover the
members of both trees, so a member that leaves the workspace or is renamed
falls to zero in every class and keeps an all-zero row. A named identity that
loses its last gate needs an `ungated` row or a `moved` row from it. A new
`moved` row starts at an identity gated in the parent or at the target of an
earlier `moved` row that the pair adds. A non-doctest gate on an ungated
identity, or inside one, fails. A newly gated identity needs a
`retained` row, added in that pair, of any change that the pair lands,
unless a new `moved` row names it as its target. A member's `doctest` count
may fall only when the changes the pair lands declare
`doctests_removed = { "<member>" = N }` with their total N equal to the number removed.
A fall without declarations, a different total, and declarations for a
member whose count did not fall each fail, naming the member, both counts,
and the commit. N must be a positive integer for a member that
`feature-gates.toml` lists.

A gate site is test-only when a route reaches its file and every route from a
production target (lib, main, bin, `build.rs`) passes a test-gated declaration.
The check resolves file-level `mod` lines by Rust's default path, file-level
`#[path]` modules, and `include!` with a string literal. Any other form, such
as a `cfg_attr` carrying `path`, a non-literal `include!`, or a `mod` line
inside an inline module, fails as an "unresolved module form". The check finds
candidates in every member file, reached or not: each out-of-line `mod` item,
each `path` or `cfg_attr` attribute, and each `include` macro, whatever the
spacing or delimiter. A `use` item that imports `include`, `include_str`, or
`include_bytes`, renamed or not, is an unresolved form too. A `cfg_attr`
carrying `path` makes its `mod` item
unresolved in any attribute order. A file that a production target names
stays production when a test target names it too. A `module_form` row in
`consolidation-donors.toml` declares an unresolved form with its target file
and its class, `test` or `production`. It names the form by `file` and `line`.
For a plain `mod` item, one without a `path` or `cfg_attr` path attribute whose
enclosing blocks are all inline modules, it may use `file` and `module`
instead, so the row survives line shifts. The module path joins the inline
module names from the file root and the declared name with `::`, such as
`tests::durable::publication`. A row holds exactly one of `line` and `module`
and matches exactly one unresolved form. Two forms of one module path need
`line` rows. A `line` row refuses two forms on one line; plain `mod` items
there can use `module` rows, and other forms need separate lines. Each unresolved
form needs a row, two rows for one form both fail, and each row is checked
before any row classifies a file. An attribute name written as a raw
identifier, such as `r#path`, counts as its plain spelling.

The
`feature-discipline` CI job runs `check-consolidation.py event` on a
full-history checkout. A pull request into `next` checks its merge result
against its base. It compares the landed keys at the merge base of
`BASE_SHA` and `HEAD_SHA` with those at `HEAD_SHA`.
When they differ, it checks every first-parent pair from that merge base to
`HEAD_SHA`. An unforced
push into `next` checks every first-parent pair it adds. Every other event checks the
checked-out tree alone.

#### Donor manifest

Each `[[donor]]` row of `consolidation-donors.toml` names a duplicated body
at the baseline commit: its `spans`, the `symbols` it reserves, its `owner`
change, the change that `deletes` it, and its `kind`, `remove` or `retain`.
A `retain` row also names its `retain` adapters, the body they
`delegates_to`, and a `reason`. `check-consolidation.py tree` refuses
unknown or duplicate keys, an unknown owner or deleting change, a span
outside its baseline file or overlapping another row's span, a symbol in two
rows, and a `pending_expansion` after its owner lands.

Production code is every file that a production route reaches, including a
`#[path]` target outside `src/`. Comments, strings, test items, and test
files do not count. The checks match tokens, so whitespace and line breaks
do not matter: `fn` and its name on two lines, or `canonical_commit :: x`,
still match. A pattern that holds a comment or a numeric literal is refused,
naming its row. The source lexer reads the pattern, so `//` inside a string
literal is no comment. Once the deleting change of a `remove`
row lands, no `absent` pattern stays in the production code of its `scope`.
Once its owner lands, `single` has exactly one definition in that code,
counting `fn`, `const`, `static`, `static mut`, `struct`, `enum`, `union`,
`type`, `trait`, `mod`, and `macro_rules!` items. No other production
function body of the scope holds a `sequences` entry in order. Each
retained adapter exists, and its body names `delegates_to`. A function body
is the first `{` group after its name at depth zero of parentheses,
brackets, and angle brackets, where the `>` of `->` closes nothing.
Parenthesized and bracketed groups, and brace groups inside angle brackets,
are skipped whole, so `[u8; {1}]` in a signature is never the body. The body
excludes the `fn` items nested in it. The same span decides the function
that keys a scanner allowlist. A function whose signature holds a macro
invocation, such as `-> ty!{()}`, is refused as a "macro in a function
signature", naming the file and the function.

In a pair, a donor row is never removed. A pair may land several change keys.
A row changes, or is added, only when its owner or deleting change is among
those keys. After its deleting change landed, only a rename changes a row.
A rename replaces `scope` paths and the identifiers in `absent`, `single`,
`sequences`, `retain`, and `delegates_to`. Paths and identifiers each pair one
to one across the rows of the pair. A rename leaves every other field and each
list length equal. The production code of the parent defines each old name and
that of the child none of them; each new name is the reverse. Git must find each
Rust file at or under an old path, at least one, renamed to the same place under
the new path.
The pair that adds the first donor rows adds them freely.

Each `[[scanner]]` row names a member `src/` or `tests/` file that reads Rust
source, and no two rows name the same suite. A row lists the files the suite
reads and its allowlist constants with their element counts. A constant
inside a function is keyed `function::NAME`, by its innermost enclosing
function. When two functions of one name in a suite declare the same
constant, the suite fails as ambiguous, naming both lines. A read is an
`include_str!` of one string literal naming a `.rs`
file, with any spacing around the `!`, or a string literal naming a `.rs`
path with a slash outside a `path` attribute. An `include_str!` of any other
argument fails as an "unresolved source read". The rows must equal the
measured suites, and no allowlist count rises in a pair. A suite that the
parent commit lacks, such as a renamed one, counts from an empty allowlist.
