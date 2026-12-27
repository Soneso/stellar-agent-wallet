# Testing

Read when you choose the checks for a change, repeat a CI job, or find out why a gate is red.

## Which command for which change

Start with the crate you changed, in both feature states where it has `mainnet-write`. Its `Cargo.toml` lists its features: leave out one that it does not have, or cargo stops:

```bash
cargo test -p <crate> --features test-helpers
cargo test -p <crate> --features mainnet-write,test-helpers
```

The CLI and MCP crates have `mainnet-write` on by default, so add `--no-default-features` for the off state.

Never pass `--all-features`. It turns on features that write to the real keychain or need live accounts.

| Change | Also run |
| --- | --- |
| A public item or its documentation | `cargo test -p <crate> --doc`, except for the CLI, which has no library; nextest runs no documentation tests |
| A gate for `mainnet-write` | `python3 .github/scripts/check-consolidation.py tree` and `check-feature-discipline.py` |
| The approval pages | The two `node --test` commands of the `inbox-js` job in `ci.yml` |
| A script under `.github/scripts/` | Its `test-<name>` neighbor |
| A workflow | `python3 .github/scripts/check-workflow-invariants.py` and `check-feature-discipline.py` |
| `scripts/deploy/` | `bash scripts/deploy/test-deploy.sh` |
| `vendor/`, `contracts/`, or a digest | [Vendored Wasm](vendored-wasm.md) |
| Markdown | `python3 .github/scripts/check-docs-style.py <file>` and `python3 .github/scripts/check-install-surface.py` |

Three traps:

- MCP tests start the CLI executable. After a change of features, an old executable gives wrong results. Build both first: `cargo test -p stellar-agent-cli -p stellar-agent-mcp --no-run`, with the features of the test.
- Without arguments, the Markdown checks read tracked files only. A new page passes unseen until Git tracks it. Pass it to the style check by name. That check refuses `CHANGELOG.md` and `vendor/`.
- The workflow checks and `check-feature-discipline.py` need PyYAML. The preflight prints how to install it in a virtual environment.

## Preflight

`bash .github/scripts/preflight.sh` selects gates from the changed files. `--list` prints the commands and runs none. It compares with `next`. Without that branch, pass `--base <ref>`.

A green preflight says nothing about these, which run only in CI:

- the Windows jobs, and the native keyrings of the `platform-keyring` job;
- the feature combinations of `stellar-agent-test-support`;
- the changelog guard;
- the rebuild of the vendored Wasm.

## What CI runs

`ci.yml` skips jobs for changes of documentation only and for changes without Rust input. An unknown path runs everything. `docs_paths.py` decides what counts as documentation. This includes the Markdown files under `skills/` and `.agents/skills/`, but not the skill archives.

The required check is `ci-result (<branch>)`. Look for the first failed or wrongly skipped job behind it.

### Repeat a job

`preflight.sh --full --list` prints most job commands. These differ in CI.

One shard of the tests. For the other state, drop `--no-default-features` and add `mainnet-write` to the features:

```bash
cargo nextest run --workspace --no-default-features --features test-helpers,test-hooks,test-loopback,verifier-registry --partition count:1/3 --profile ci
```

The payment test of `test-extra` that needs its own feature:

```bash
cargo test -p stellar-agent-cli --no-default-features --features testnet-acceptance --bin stellar-agent -- commands::pay::tests::protected_testnet_pays_once_after_a_separate_consent --exact
```

Never run the `keyring_platform` target of the `platform-keyring` job on a person's machine: it writes to the real keychain. Add `--no-run` to compile it only.

nextest gives each test its own process, and `cargo test` does not. Repeat a failure with the runner that failed.

### Coverage

The floors are in `check-coverage.py`, per crate and feature state. A new crate gets `DEFAULT_FLOOR`.

The label `coverage` makes a pull request into `next` measure before the merge. It takes effect with the next push or reopen.

## Tests that need more than the machine

| Need | Where | How |
| --- | --- | --- |
| Testnet | `*_testnet_acceptance` targets | Only through `run-testnet-acceptance.sh`; see [Live runs](live-runs.md) |
| Public RPC, by hand | `balances_live.rs` and `pay_live.rs` | A person starts them |
| A browser | `*_browser_acceptance` targets | Chromium; the HTTPS cases run on Linux only |
| A real keychain | `keyring_platform`, `platform_provisioning_testnet_acceptance` | CI, or a dedicated account |
| A Ledger | Two tests in network `src/signing/hardware.rs` | A person with the device |
| Windows | The `windows-*` jobs | CI only |

When a change touches file locks, stored keys, or console signals, wait for the Windows jobs.

A suite whose feature is missing compiles to zero tests and exits with 0. Check the number of tests that ran, not only the exit code.

## Data that changes with the code

A gate compares these files with the code. Change them in the same commit.

| When you | Update |
| --- | --- |
| Rename or move a test that proves a claim | `proof-matrix.toml`, and the test's name in `docs/security-model.md` |
| Add a crate, or change a `mainnet-write` gate | `feature-gates.toml`, and `consolidation-donors.toml` where the check asks for it |
| Add a cargo or cross call to a workflow or script | The reviewed inventory in `check-feature-discipline.py` |
| Add a feature | The product or test features in `check-feature-discipline.py`, and the feature lists in `ci.yml` |
| Add a live suite | `SUITES` and `suite_storage` in `run-testnet-acceptance.sh` |
| Add a test that shares a process-wide resource | Its `serial` keys, in the order that `check-serial-order.py` demands; another order can deadlock |

After you rename tests, run the proof matrix for `feature-off` and `feature-on`:

```bash
python3 .github/scripts/check-proof-matrix.py --configuration feature-off --workspace
```

The gate counts may fall, not rise, except for documentation tests.
