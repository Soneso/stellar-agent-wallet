# Dependencies, toolchain, and licenses

Read when you add or update a crate, a GitHub Action, a gate tool, or the Rust toolchain, or when `cargo deny` fails.

## A crate

Most versions stand in `[workspace.dependencies]` of the root `Cargo.toml`. Some stand in the `Cargo.toml` of one crate, so search for the declaration.

A person decides about a new dependency in code that sees keys.

1. Change the pin. Update only that crate, with `cargo update -p <crate>@<locked-version>`. The version matters when `Cargo.lock` holds two. A plain `cargo update` moves everything.
2. Read the diff of `Cargo.lock`. Look for new crates, build scripts, and procedural macros, not only for the version.
3. Read the upstream changes for new default features.
4. Run both checks. Preflight runs the first one only with `--full`:

   ```bash
   cargo deny check
   cargo machete
   ```

5. Run the tests of the crates that use it, in both feature states.

### Crates with a hidden contract

The compiler does not notice when these change:

| Crate | What to check |
| --- | --- |
| `stellar-rpc-client` | The wallet tells a lost answer from a refusal by its own text `No status yet:`. In network, compare `send_transaction_response` and `accepted_hash` in `src/client.rs` with `is_definitive_send_refusal` in `src/submit.rs`, and run the two tests below |
| `libsodium-sys-stable` | The file names in `.github/scripts/release/sodium.sh`, which the Windows build downloads |
| `rmcp` | Default features stay off. They bring in `chrono`, which has an open advisory |
| `webbrowser` | The feature `hardened` stays off |
| `stellar-accounts`, `soroban-sdk` | The types must match the vendored contracts; see [Vendored Wasm](vendored-wasm.md) |
| `@stellar/mpp` | The version in `interop/stellar-mpp-js` and `MPP_TYPESCRIPT_SDK_PIN` move together |

A wrong answer for `stellar-rpc-client` can report a payment as refused although it was sent. These tests use the real client:

```bash
cargo test -p stellar-agent-network --features test-helpers a_transport_failure_after_the_record_returns_the_timeout_shape
cargo test -p stellar-agent-network --features test-helpers a_refused_send_retains_the_reservation_and_sequence
```

## Advisories and licenses

`deny.toml` gives the reason and the condition for removal beside each exception. When you update a crate that an entry names, test whether the entry can go: remove it, and run `cargo deny check`.

For a new advisory, look for an update, a feature that can be turned off, or another crate. When none works, show the person whether the wallet reaches the affected code, and let them decide about an exception.

Only permissive licenses are allowed. The exception for `nacl` holds because that crate is compiled for Wasm only and never reaches a shipped executable. Check this again when `stellar-baselib` changes. `cargo deny` does not see copied source code: keep its license text and attribution with it.

## The Rust toolchain

One pull request changes all of these:

- `rust-toolchain.toml`;
- each `toolchain:` input with a version in the workflows;
- `RELEASE_TOOLCHAIN` in `release.yml`, `publish.yml`, and `release-rehearsal.yml`;
- the expected steps in `check-workflow-invariants.py`, and the cases in its self-test.

Find them with a search for the old version:

```bash
git grep -nF '<old version>' -- .github rust-toolchain.toml
```

Leave the versions in `rebuild-vendored-wasm.sh`, `vendored-wasm.yml`, and the `vendor/` records alone. Another compiler gives other bytes.

Then run the workflow check with its self-test, and clippy in both feature states:

```bash
python3 .github/scripts/check-workflow-invariants.py
python3 .github/scripts/test-check-workflow-invariants.py
```

Do not merge a toolchain update to `main` between a tag and the end of its publish run.

## GitHub Actions

Actions are pinned to a commit, with the version in a comment. Check that the commit belongs to that release: a commit from a fork resolves too.

`check-workflow-invariants.py` holds the expected commits of several actions. An update by Dependabot therefore fails until the same pull request changes the script.

The SLSA generator is the exception. It stays on a version tag such as `@v2.1.0`, because its verification needs the tag and fails with a commit. When it changes, search `.github` for the old version, and change the builder in `publish.yml`, both checkers, and their tests together.

## Gate tools

`cargo-nextest`, `cargo-llvm-cov`, `cargo-machete`, and `cargo-deny` have one version in the workflows and the composite actions. Change every place, then run:

```bash
bash .github/scripts/check-gate-tool-versions.sh
```
