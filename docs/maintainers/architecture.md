# Maintainer architecture

For the wallet's actors, trust boundaries, payment flow, and custody model, start with the [public architecture page](../architecture.md).
This page maps crate ownership, dependency rules, lints, and binary wiring.
Build instructions are in [Building and testing](building.md); contribution checks are in the [review checklist](review-checklist.md).

## Workspace overview

The Cargo workspace contains 37 members under `crates/`, named `stellar-agent-*`.
Shared package metadata uses Rust edition 2024 and the Apache-2.0 license.
Of these members, 36 are published; `stellar-agent-smart-account-acceptance` holds unpublished live acceptance suites.
Shared dependency pins live in `[workspace.dependencies]` in the root `Cargo.toml`.

## Dependency layers

The layers below order normal workspace dependencies, including optional and target-gated dependencies.
Crate names omit the `stellar-agent-` prefix.
A crate depends on lower layers; the listed composite exceptions depend on earlier members of their own layer.
The CLI package depends on the MCP library. No library depends on the CLI package.

| Layer | Members and rules |
| --- | --- |
| Foundations | `xdr-limits`, `soroban-auth`, `sep5`, `windows-identity`, `loopback-http`, `toolsets`, `mcp-macros`, and `test-support` have no normal workspace dependencies. |
| Core | `core` uses `xdr-limits`, `soroban-auth`, optional `test-support`, and `windows-identity` on Windows. `headless-keyring` uses `windows-identity` on Windows. |
| Network and installation | `network` builds on `core`, `headless-keyring`, `soroban-auth`, `xdr-limits`, and optional `test-support`. `toolsets-install` uses `toolsets` and `core`. `sep45` uses `core`, `soroban-auth` and `xdr-limits`. |
| Domain libraries | `nonce`, `pool`, `claimable`, `smart-account`, `defi`, `stablecoin`, `sep7`, `sep10`, `sep48`, `sep53`, `anchor`, and `toolsets-runtime` depend only on earlier layers. |
| Composite libraries | `sep43`, `x402`, `x402-identity`, `mpp`, `dex`, `defindex`, `webauthn-bridge`, `approval-ui`, and `approval-remote`. Within this layer, `x402` and `mpp` depend on `sep43`; `approval-remote` depends on `approval-ui`. |
| Server library and binary | `mcp` is a library over the layers above. `cli` builds the one executable and depends on `mcp`. |
| Acceptance | `smart-account-acceptance` is a test-only leaf above `mcp`; it does not depend on `cli`. |

`defi` defines contract pins, typed previews, and adapter interfaces.
`dex` and `defindex` implement its trade and vault adapters through `smart-account` submission.
`stablecoin` supplies classic trustline helpers over `core` and `network`; `cli` and `mcp` wire the trustline commands.

## Workspace lints

Every crate inherits `[workspace.lints]` through `[lints] workspace = true`.

```toml
[workspace.lints.rust]
unsafe_code = "deny"
missing_docs = "deny"

[workspace.lints.clippy]
all = { level = "deny", priority = -1 }
missing_errors_doc = "deny"
missing_panics_doc = "deny"
needless_pass_by_value = "deny"
unwrap_used = "deny"
expect_used = "deny"
panic = "deny"
print_stdout = "deny"
print_stderr = "deny"
dbg_macro = "deny"
```

The workspace denies `unsafe_code`.
The core library additionally forbids unsafe code with `#![forbid(unsafe_code)]`.
Each production exception is a scoped `unsafe_code` allow around an operating system call.
Tests have additional scoped allowances.
Errors use typed results; output uses JSON envelopes and redacting logs.
Scoped allowances document necessary exceptions.
The [lint gate](building.md#lint) enforces these rules.

## The one executable

`stellar-agent-cli` builds `stellar-agent` from `src/main.rs`.
The external-command convention also makes it discoverable as `stellar agent ...`.
It selects the server role before tool startup: `stellar-agent mcp serve`, or a
run under the file name `stellar-agent-mcp`, enters the public server entry of
the `stellar-agent-mcp` library. That library has no executable target.
Releases and the deployment install the executable under both names as
byte-equal copies.

MCP directly links `sep7`, `sep43`, `sep48`, `sep53`, `anchor`, `x402`, and `x402-identity`.
The CLI and MCP crates both link `mpp`, which uses `sep43`.
`sep10` reaches MCP through `x402-identity`; the executable does not link `sep45`.

The CLI's `package.metadata.binstall` block installs `stellar-agent` from the release archive, which holds both names.
See [Getting started](../getting-started.md) for installation and [Building](building.md#building) for source builds.

## Per-crate responsibility

| Crate | Responsibility |
| --- | --- |
| `stellar-agent-core` | Typed amounts, errors, envelopes, profiles, policy engines, approvals, and audit records. Its `policy`, `approval`, and `audit_log` modules provide synchronous evaluation and stores, including the TOML approval store with its exclusive lifetime lock. Owns the receipt store, audit tip anchor, binding, and consent outbox. Wallet unlock and seed access are synchronous and runtime-free; Tokio bounds sequential RPC deadlines. |
| `stellar-agent-network` | Async Stellar RPC client and wallet transaction infrastructure; see the [API catalog](../../crates/stellar-agent-network/src/lib.rs). Enforces endpoint identity, signature-network binding, witnesses, and submission recording. Owns keyring initialization, the policy window store, counterparty cache, and the sequence floor that helps avoid reusing account sequences. Library embedders use idempotent submission to detect duplicate envelopes. Shipped paths use ordinary submission, a deadline-limited variant when send time is bounded, or authorized submission for checked authority; see [submit](../../crates/stellar-agent-network/src/submit.rs). |
| `stellar-agent-claimable` | Claimable-balance domain logic: balance-id normalization, predicate evaluation, entry and trustline fetch, and claim preview; drives the `claim` verb. |
| `stellar-agent-sep5` | SEP-5 / BIP-44 HD ed25519 key derivation (`m/44'/148'/index'`, SLIP-0010 hardened) from a BIP-39 mnemonic or seed; no I/O or RNG. |
| `stellar-agent-xdr-limits` | Leaf crate supplying recursion-depth and length bounds for decoding untrusted XDR. |
| `stellar-agent-soroban-auth` | Leaf crate mapping a Soroban credential arm to its authorization preimage (envelope type 9, or CAP-71 envelope type 10), building the preimage, and hashing it into the signature payload. |
| `stellar-agent-nonce` | HMAC-SHA256 wallet-issued nonce, in-memory TTL replay window, `ToolCatalogue` trait, and nonce-key rotation. |
| `stellar-agent-smart-account` | Off-chain orchestration over OpenZeppelin `stellar-accounts`: deployment, context-rule install, WebAuthn passkey signer, threshold updates, signer-set baseline checks before signing, wasm-hash pinning, verifier migration, multicall, and upgrade timelock. |
| `stellar-agent-webauthn-bridge` | Loopback-only HTTP listener ferrying browser WebAuthn ceremony bytes into the core approval store, behind a host/origin/CSP/body-limit middleware stack. |
| `stellar-agent-loopback-http` | Shared HTTP middleware for Host and Origin allowlists and security headers. The `brand` module supplies page identity and styles; `escape` provides HTML escaping for dynamic text. |
| `stellar-agent-approval-ui` | Localhost approval-inbox web UI: a loopback HTTP server surfacing the pending-approval queue for browser approve/reject (`approve serve`). |
| `stellar-agent-approval-remote` | TLS-protected, passkey-authenticated remote approval surface: approve or reject pending actions from a device other than the wallet host (`approve serve --remote`). |
| `stellar-agent-windows-identity` | Safe wrappers for Windows user identity and DPAPI encryption, with scoped `unsafe` calls to Win32. Builds on other platforms with error types only; consumers gate the dependency to Windows. |
| `stellar-agent-headless-keyring` | Explicitly selected file-backed credential store with sidecar locks. Uses XChaCha20-Poly1305 with an operator-supplied key or Windows DPAPI. Configuration failures refuse access. |
| `stellar-agent-pool` | SEP-5-derived channel-account pool with in-pool sequence management for concurrent submission without `tx_bad_seq`. |
| `stellar-agent-sep7` | Inbound `web+stellar:` URI parse and anti-phishing origin-domain signature verification; never signs, submits, or auto-POSTs. |
| `stellar-agent-sep10` | SEP-10 web-auth client: challenge parse and validation, JWT session, HTTP challenge fetch and submit, ephemeral-key flow, and authorized completion with a message-use receipt, for Testnet in both builds and for Mainnet with `mainnet-write`. |
| `stellar-agent-sep43` | SEP-43 `ModuleInterface` dispatch substrate (`get_address`, `sign_transaction`, `sign_auth_entry`, `sign_message`, `get_network`). |
| `stellar-agent-sep45` | SEP-45 contract-account web-auth: challenge validation, JWT session, ephemeral and persistent auth-entry signing. |
| `stellar-agent-sep48` | SEP-48 contract-interface typed-arg preview and SEP-47 contract-interface discovery; non-authoritative display only. |
| `stellar-agent-sep53` | SEP-53 prefixed message sign and verify over ed25519. |
| `stellar-agent-anchor` | Privacy-first anchor client: SEP-6 `/info` discovery and SEP-24 interactive-URL hand-off with same-domain SSRF bind; never opens or follows the URL. |
| `stellar-agent-toolsets` | `TOOLSET.md` format parse, capability-manifest validation, and the pre-canonicalization argument-validation guard; format and parse substrate only. |
| `stellar-agent-toolsets-install` | Toolset install and uninstall with hash verification, ed25519 publisher signature and trust set, safe tar extraction, attestation gate, toolsets directory lock, and an atomic pin record authenticated by an HMAC under the installation's pin key. |
| `stellar-agent-toolsets-runtime` | Capability-to-tool matrix, gated resolver, signing denylist, pin and manifest-digest verification, and the enforcement bounding what the toolset dispatcher routes (not the server's native tools). |
| `stellar-agent-defi` | DeFi-adapter substrate: contract-pin framework, the typed-preview trait, and the dispatch-verb seam (`vault`/`trade`); ships no live verb. |
| `stellar-agent-defindex` | DeFindex vault adapter: typed deposit and withdraw with a mandatory minimum-output floor (`amounts_min`, `min_amounts_out`), role disclosure, upgradable-flag refusal gate; drives the `vault` verb. |
| `stellar-agent-dex` | Soroswap router-direct swap adapter with absolute `amount_out_min`, pre-sign slippage re-verify, token canonicalization, bounded deadline, venue allowlist and router pin; drives `trade`/`quote`. |
| `stellar-agent-stablecoin` | Stablecoin substrate: USDC/EURC issuer pins, denomination resolver, USDT hard-refusal, clawback disclosure, typed trustline preview; backs the `trustline` verb. |
| `stellar-agent-x402` | This library builds and signs Exact Stellar payments. On either checked chain, it consumes the payment intent before signed re-simulation and returns a separate release authorization. |
| `stellar-agent-x402-identity` | This library verifies the counterparty through SEP-10. On either checked chain, it binds the challenge to the payment and returns a receipt for that payment. The JWT travels in the HTTP request and does not change the payment XDR. |
| `stellar-agent-mpp` | Strict testnet sponsored MPP charge parsing, request binding, simulation, one-shot payer authorization, durable lifecycle, credential encoding, receipt observation, and ledger reconciliation; shared by CLI and MCP. |
| `stellar-agent-mcp-macros` | Proc-macro crate exporting `#[mcp_tool_router]`, which scans `#[mcp_tool_item(...)]` markers and emits `inventory::submit!` tool-registry entries. |
| `stellar-agent-mcp` | MCP stdio server library, run by the `stellar-agent` executable: `WalletServer`, the bounded stdio transport, per-family tool modules, and the inventory-collected tool registry feeding the policy engine. |
| `stellar-agent-cli` | The `stellar-agent` executable (discovered as `stellar agent ...`): a clap dispatch layer over the library crates, and the MCP server under `mcp serve` or the `stellar-agent-mcp` name. |
| `stellar-agent-test-support` | Dev-only harness: log-capture and secret-leakage assertions, in-memory keyring mock, XDR and strkey fixtures, HTTP and contract doubles, live-network testnet helpers. |
| `stellar-agent-smart-account-acceptance` | Unpublished member holding the smart-account live testnet suites that drive a browser, the MCP server, the WebAuthn bridge, or the SEP-48, DeFi, and DeFindex crates. Its `testnet-integration` feature activates every dependency, so offline builds compile an empty library. |

## Crate kinds

The workspace contains one binary package, the `mcp-macros` procedural macro, ordinary libraries, and test helpers.
`test-support` serves test code; `core`, `network`, `defi`, and the acceptance member enable it through optional dependencies.
`windows-identity` builds on every platform; `core`, `headless-keyring`, and `cli` gate their dependency to Windows.
The acceptance member's dependencies activate through its test feature.

### Approval error taxonomy

`WalletError::Approval(ApprovalFailure)` belongs to `ErrorCategory::Approval`.
Each variant exposes an `approval.*` wire code and a plain diagnostic message, except `ApprovalFailure::RemoteTlsUnavailable`, which exposes `approve.remote_tls_unavailable`.
The CLI and shared attestation API map store errors in their call-site context.
`approval::error::ApprovalError` is the store error type.
The UI classifies failures through `WalletError::code()`.
The shared MCP envelope carries these codes; direct JSON-RPC approval errors use their message form.
MCP attestation validation reports missing and expired approvals as `policy.approval_required`.

## Link-time tool wiring

Each MCP tool carries `#[mcp_tool_item(...)]` inside a `#[mcp_tool_router]` implementation.
The macro emits an `inventory::submit!` registration; `WalletServer::new` collects the records into the descriptor map.
Duplicate names are fatal startup errors.

The MCP gate evaluates each gated call through `PolicyEngine::evaluate_in_snapshot` with a descriptor and arguments.
On mainnet it runs the mainnet evaluation over the same snapshot.
The result includes the decision and sized value effects, which submission recording uses without deriving them again.
The profile selects Noop or the signature-verified V1 engine.
See the [payment flow](../architecture.md#one-agent-payment-end-to-end) for the order of checks, approval, and submission.

### Submission recording

`WalletSubmissionRecorder::pre_send_inner` coordinates ordinary, exposed and authorized persistence before sending.
It shares receipt claiming, pending append, accounting completion, submitted marking and refusal dispatch.
Named accounting actions preserve reservation ownership and checked grant consumption.
Only the authorized adapter returns a consumption proof, after completion.
Both surfaces prepare one `PreparedRecorder` before the mint. Its `bind_authorized` takes the minted window entries and the operation attempt from the authorization, attaches the ledger observation, and cannot fail.
Both surfaces sign and submit through `sign_and_submit_authorized`. Each execution body takes mainnet and protected testnet through `CheckedWriteContext`; the write latch still refuses protected testnet at every entry. The function first refuses a recorder or context of another authorization, without signing or cleanup. The recorder's own pre-send hook refuses the grant of another authorization before any effect, so it ends no attempt and releases no spend. Before the pre-send hook, a refusal invalidates the authorization and then ends the attempt; inside the hook the recorder ends the attempt, and the invalidation follows.
The forwarding recorders preserve exposed outcome translation and the authorized entry mark.

Receipt, audit and ledger writes commit separately. Refusal prevents this call's send and triggers stage-specific cleanup or exposure retention. Cleanup is best effort; failures are logged.
Early unexposed refusals attempt to end the attached operation without removing older records.
A repeated scope refusal after exposure retains charges and attempts unknown-outcome and approval recording.
Proof that this authorized attempt never sent permits releasing its authorization-derived records, even if the recorder has no local entries.
Mainnet and protected testnet receipt claiming nests writer, window and receipt locks. Operation-backed consumption holds writer before window through exposure audit.
The guards end before cleanup, completion or asynchronous work.

### Account views

`stellar-agent-network::policy_view::AccountViewAdapter` connects network account data to the policy engine's reserve and identity views.
Keeping the adapter in `network` uses its existing dependency on `core`.
MCP handlers, CLI `accounts create`, and the payment workflow in `network` construct it directly.
`stellar-agent-mcp::policy_adapter` re-exports the type.

### In-process state

`WalletServer` holds a nonce replay window, a prepared-payment map, and a sequence-floor tracker behind separate Tokio mutexes.
The replay window belongs to one server instance; the nonce boot salt belongs to the process.
The tracker records the highest confirmed sequence per source in a bounded map with oldest-entry eviction.

Classic payment, claim, trustline, and account-creation handlers consult the tracker after fetching an account.
If a read is behind the floor, they poll again for a bounded interval.
The floor is advisory: an unresolved stale read proceeds and can receive `submission.sequence_number_stale` at submission.

One shared `TrackerHook` type implements the network crate's `SequenceFloorHook` trait for MCP callers.
DeFi handlers pass it through `DefiAdapterCtx` into `SubmitInvokeArgs`.
The smart-account submit path polls through that hook and records confirmed sequences back into it.
Classic and DeFi handlers therefore share the same floor for each source.
Other callers can leave the hook unset.

The CLI starts a fresh process per invocation.
See [Two sessions on one profile](security-internals.md#two-sessions-on-one-profile) for durable stores, lock contention, and restart limits.

## CLI dispatch

The CLI uses a clap `Subcommand` tree in `main.rs`, dispatching to command `run` functions over library crates.
Its top-level commands are `mcp`, `approve`, `tx`, `audit`, `accounts`, `balances`, `counterparty`, `friendbot`, `fees`, `pay`, `mpp`, `pool`, `profile`, `credentials`, `vault`, `trade`, `trustline`, `claim`, `toolsets`, and `smart-account`.

Before dispatch, `main` installs redacting logs and scans the active profile's audit log for context rules that reference revoked or retired verifier hashes or hold an incomplete pin record.
`profile init`, `profile enable-mainnet`, and the `profile policy` verbs skip the scan, and a profile that does not load skips it silently.
This local advisory makes no network calls and never aborts startup.
Commands render a JSON `Envelope`; success exits with `0`, and errors exit with `1`.
Some verbs add exit codes of their own, such as `3` and `65` from `profile policy-check`; the [profile reference](../cli-reference/profile-and-governance.md) defines them.

## Security detail

The public page describes [guarantees and enforcement](../architecture.md#guarantees-and-who-enforces-them).
Implementation detail lives in [Security internals](security-internals.md):

- [Attestations](security-internals.md#attestation-primitive) and [nonces](security-internals.md#nonce-scheme).
- [Audit records](security-internals.md#audit-hash-chain), tip anchors, bindings, and the consent outbox.
- [Network binding](security-internals.md#submit-layer-network-binding) and submission recording.
- [Policy evaluation](security-internals.md#policy-v1-evaluator) and its persistent spending windows.
