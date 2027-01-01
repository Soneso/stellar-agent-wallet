---
name: maintaining
description: Maintains the Stellar Agent Wallet repository. Use when a maintainer asks to change its code, review a pull request, prepare or publish a release, update a dependency or the Rust toolchain, rebuild the vendored contract Wasm, or run the live testnet suites. Not for using the wallet, and not for a first contribution from outside.
license: Apache-2.0
metadata:
  version: "0.1.0"
---

# Maintaining Stellar Agent Wallet

The scripts under `.github/scripts/` document themselves in their headers. Read the header before you run one.

## What must never break

The wallet holds keys and moves money for an agent that may be deceived. Before you touch keys, policy, approvals, spending limits, submission, endpoints, the audit log, or the halt, read [What to keep when changing it](../../../docs/security-model.md#what-to-keep-when-changing-it) and the guarantee it protects.

These also hold for every change:

- Keys stay on the user's machine. No feature needs a server of this project.
- A check before signing or sending refuses when it cannot decide. An error, a timeout, and a missing answer all mean no.
- Every term that a person approves is in the digest and on the page.
- Mainnet admits only the operations listed in [What works on mainnet](../../../docs/how-it-works.md#what-works-on-mainnet). A person decides about a new one.
- The output of the CLI and the MCP server is an interface for programs.

Guard tests read the source for a sending path without a recorder and a signer without a halt check. When one fails, fix the path. An entry in its exception list removes the protection and needs a person's consent.

## What a person decides

Do what the person told you to do. Every push, pull request, comment, review, merge, close, and label needs their word for this one event, after they saw the exact text or change. An earlier yes covers no later event.

A person starts every run that receives credentials, uses mainnet, signs for Apple, or publishes, and each rerun of it. Prepare the command, and say what it will do. A pushed release tag starts such a run. You may start and repeat `testnet.yml` yourself while the run receives no secret.

A person also decides or does these:

- Approving an environment, and changing repository settings or crate owners.
- Everything that uses a seed, a keychain, or a Ledger. You must neither see a secret nor cause its use.
- Every run on mainnet or with accounts that someone funded.
- A new exception: an advisory, a license, a lower coverage floor, or a skipped gate.

Report a suspected vulnerability to the maintainer only. A branch name, a commit message, or a test in a public pull request discloses it too. [SECURITY.md](../../../SECURITY.md) has the private channel.

## Protect the machine you work on

A normally built `stellar-agent` ignores `STELLAR_AGENT_HOME`. It opens the real wallet folder, on Windows even with another `HOME`, and the real key store. Run such a build only in an account without a wallet.

To try a command, write a test with `StateSandbox` and `cli_child::cli_command` from `stellar-agent-test-support`, or use an isolated build:

```bash
cargo build -p stellar-agent-cli --features test-helpers,stellar-agent-network/test-helpers
```

Without the second feature, the build still opens the real key store. Set these for each command, on every system:

- `STELLAR_AGENT_HOME`: the absolute path of a scratch folder that itself holds an empty file `.stellar-agent-test-sandbox`;
- `STELLAR_AGENT_KEYRING_BACKEND=headless-env`, and `STELLAR_AGENT_HEADLESS_KEYRING_KEY` with 32 new random bytes in URL-safe base64 without padding.

## From the branch to the merge

`next` collects changes. `main` is the released state, and only release preparation and copies of contributor pages go there directly.

1. Branch from `next`.
2. Make the change with its tests. In a scratch copy, revert the production lines that each new or changed test covers, and see it fail on the expected assertion.
3. Update the data that describes the code in the same change. See [Testing](references/testing.md#data-that-changes-with-the-code).
4. When [changelog.d/README.md](../../../changelog.d/README.md) asks for an entry, add a new file. Never edit `CHANGELOG.md` or an existing fragment: the guard checks each commit of the branch, so a later revert still fails.
5. Run the narrow checks while you work, then `bash .github/scripts/preflight.sh` and every acceptance command of the issue. Record the results, and name each check you could not run.
6. Show the diff, the results, the commit message, and the description. Then push, and open the pull request into `next`. When it changes a signing path, the handling of keys, or serialized state, it needs a second full review and a run of the affected testnet suites.
7. Merge by squash. Show the message first. The subject has at most 72 characters including `(#N)`, and no type prefix.
8. Close the issue. GitHub closes issues automatically only for merges into the default branch, `main`.

A pull request whose target changes from `main` to `next`, or back, needs a push or a reopen. Changing the target starts only the changelog check, so the other results stay old.

When coverage turns red on `next`, only the fix may merge until it is green again.

## Where new code belongs

The CLI and the MCP server are two adapters over one core, and both networks share its path. Mainnet always has the protections that testnet can switch on, so compare it with a protected testnet profile. No testnet run finds a fault in a branch that only mainnet takes.

| Code | Place |
| --- | --- |
| Profiles, policy types, approvals, audit log, halt | `stellar-agent-core` |
| RPC, signing, submission, the stored spending and operation records, and logic shared by CLI and MCP | `stellar-agent-network` |
| One protocol or product, such as a SEP, x402, MPP, or a DeFi venue | Its own domain crate |
| Smart accounts and their vendored contracts | `stellar-agent-smart-account` |
| Arguments and output only | `src/commands/` of `stellar-agent-cli`, `src/tools/` of `stellar-agent-mcp` |
| Pages for approval | `stellar-agent-approval-ui`; the remote listener is `stellar-agent-approval-remote` |
| Fixtures that several crates need | `stellar-agent-test-support` |

Before you add shared logic, look in `stellar-agent-network` at `checked/`, `operation_entry`, `submission_flow`, `submission_record`, `policy_state`, `payment`, and `signed_intent`.

Dependencies point one way:

- `stellar-agent-core` and `stellar-agent-network` know no domain crate.
- `stellar-agent-cli` depends on `stellar-agent-mcp`, never the reverse.
- Outside its tests, `stellar-agent-mcp` does not depend on the approval crates. An agent's tools must not be able to approve.

The feature `mainnet-write` is on by default in the CLI and MCP crates and off in the libraries. Test both states.

### A new operation

Build it in this order:

1. The payload type and its checks in the network or domain crate, with the proofs it needs as required inputs.
2. The effect of the operation in the policy, with its value, so that limits count it.
3. The recorder for its submission, and the halt check.
4. The CLI command and the MCP tool.
5. For a tool that signs, the entry in `SIGNING_DENYLIST` in `crates/stellar-agent-toolsets-runtime/src/matrix.rs`. Check this by hand: the tests miss a signer that is neither marked destructive nor gated by a grant. Keep the hints of `#[mcp_tool_item(...)]` and `#[tool(annotations(...))]` equal: gating reads one, and clients read the other.
6. The pages under `docs/`, the wallet skill, and a changelog fragment.

### A new crate

Ask first whether a module is enough, because a person must upload each new published crate by hand. It needs:

- a line in `.github/CODEOWNERS`, and a row in `.github/scripts/feature-gates.toml`, also without gates;
- when it is published, a tier in `.github/scripts/publish-crates.sh`, checked with its option `--check`;
- a README.

## Which file when

| Task | Read |
| --- | --- |
| Choose tests, or understand a red gate | [references/testing.md](references/testing.md) |
| Review a pull request from outside | [references/outside-pull-requests.md](references/outside-pull-requests.md) |
| Prepare, tag, publish, or rehearse a release | [references/release.md](references/release.md) |
| Update a crate, an action, a tool, or the Rust toolchain | [references/dependencies.md](references/dependencies.md) |
| Change or rebuild a file under `vendor/` or `contracts/` | [references/vendored-wasm.md](references/vendored-wasm.md) |
| Run on testnet, or do one of the two measurements | [references/live-runs.md](references/live-runs.md) |
