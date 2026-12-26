---
name: stellar-agent-wallet
description: Operate the Stellar Agent Wallet through MCP tools for agent payments, account creation, trustlines, and claims with two-phase operator approval. Use the CLI for reads, setup, and operator ceremonies; CLI signing exceptions have separate policy and on-chain checks. Use when an agent needs Stellar account state, XLM or asset payments, smart-account governance, DeFi, SEP, x402, or sponsored MPP charges. Covers signed policy limits, shell access and approval authority, chain_id, the JSON result envelope, and checked authorization. The audit log records submissions, signed authorizations, approvals, and explicit key-management and lifecycle events. Standard testnet approval is available through the operator's CLI, local inbox, or remote approver; consent with mainnet protections requires an owner-pinned passkey through the local browser or signed-origin HTTPS listener.
license: Apache-2.0
compatibility: Requires the stellar-agent executable, which also runs the stellar-agent-mcp server (v0.2.0-alpha.2 public alpha; install from crates.io with a pinned version, for example cargo binstall --locked --disable-strategies quick-install,compile stellar-agent-cli@0.2.0-alpha.2, or build from source). Targets Stellar testnet (default) and mainnet.
metadata:
  version: "0.6.0"
  wallet_version: "0.2.0-alpha.2"
---

# Stellar Agent Wallet

## Overview

See [Mainnet configurations and scope](https://github.com/Soneso/stellar-agent-wallet/blob/main/docs/getting-started.md#mainnet-configurations-and-scope)
for build configuration, admitted operations, and exclusions.

The Stellar Agent Wallet is a self-custodial Stellar wallet for AI agents. It has
two surfaces over one shared core:

- **`stellar-agent`** is the CLI for reads, setup, and operator ceremonies.
  The operator manages keys, approves gated actions, and verifies the audit log.
- **`stellar-agent-mcp`** is a Model Context Protocol server over stdio. An agent
  drives the wallet by calling its MCP tools.

Both surfaces share the **policy engine**, **operator-approval spine**, and
**tamper-evident audit log**. The log records transaction submissions, signed
authorizations, approvals, and explicit key-management and lifecycle events.
MCP balance reads and payment simulations produce no automatic invocation row.
Under V1, payment simulations can reconcile overdue reservations and deliver
owed accounting events. Route payments, account creation, trustlines, and claims
through MCP's paired tools, where the pending-store approval loop exists.
Leave operator approvals and key ceremonies to the operator.

An MCP-only agent receives no operator approval tool. A process that runs as
the operator's OS user holds the operator's authority; the wallet does not
distinguish it from the operator.
On standard testnet, CLI approval checks the local OS identity; it reads consent from
standard input or `--yes` and does not establish that a human confirmed. On
mainnet it refuses `--yes` and terminal input and runs the passkey ceremony.
Shell permission rules are guard rails for a cooperative agent, not a boundary.

For an MCP-only agent, signed limits apply where V1 is evaluated, and approval
never lifts a cap. Delegated execution runs through the CLI's operator
authority under the agent key's on-chain rules. Other CLI signing paths have
separate checks; see
[CLI signing coverage](references/cli-reference.md#signing-and-approval-coverage).
Owner key re-enrollment needs no previous seed while the installation holds no
policy pin or enablement nonce. Replacing an owner protected by these
continuity records requires a rotation statement signed by the pinned owner.
The profile's `policy_owner_key_id` field is unsigned. The profile's
`[policy] engine` must match the engine the owner-signed policy selects.
The halt marker has no MAC. `profile reset-window-state` needs the owner's
signature when a policy pin or an enrolled owner exists, on every network.
These rules bind the wallet's commands; deleting or
rewriting keyring entries outside the wallet rests on the platform keyring.
Same-user processes can read keyring entries on Linux (Secret Service) and
Windows (Credential Manager). With the `headless-env` backend, any process that
can read `STELLAR_AGENT_HEADLESS_KEYRING_KEY` can decrypt every entry, on any
platform. See the
[shell-agent guide](https://github.com/Soneso/stellar-agent-wallet/blob/main/docs/agents.md#coding-agents-with-a-shell)
for the trust model and Claude Code's three permission modes.

The wallet is self-custodial and runs with no project-operated backend: keys live
in the host platform keyring, policy is evaluated locally, and nothing is sent to
a central server.

## Installation

This is a public alpha. Install the one package from crates.io. While only
prerelease versions are published, the version must be spelled out:

```bash
# Prebuilt binary (fetched from the GitHub release archive):
cargo binstall --locked --disable-strategies quick-install,compile stellar-agent-cli@0.2.0-alpha.2
# Or build from the published sources:
cargo install --locked stellar-agent-cli@0.2.0-alpha.2
```

`--locked` builds with the `Cargo.lock` published in the crate. With the
strategy flag, binstall installs only this repository's release archive and
fails on a host for which none exists; use `cargo install --locked` there.

Both commands install the `stellar-agent` executable, which also runs the MCP
server: as `stellar-agent mcp serve`, or when it runs under the file name
`stellar-agent-mcp`. The stanza below starts that name, so copy the
executable next to the installed one:

```bash
cp ~/.cargo/bin/stellar-agent ~/.cargo/bin/stellar-agent-mcp
```

Building from a clone of the release tag also works:
`cargo build --release --locked -p stellar-agent-cli` produces
`target/release/stellar-agent`; copy it to `target/release/stellar-agent-mcp`
the same way. The direct release archives already hold both names.

Point your MCP client at the server name:

```json
{
  "mcpServers": {
    "stellar-agent": {
      "command": "/absolute/path/to/stellar-agent-mcp",
      "args": []
    }
  }
}
```

The server serves the `default` profile unless another is named: pass
`"args": ["--profile", "alice"]`, or set `STELLAR_AGENT_PROFILE` in the
environment the client spawns it with. The flag wins over the variable. A
mainnet profile or a protected testnet profile loads only with `--profile <NAME>`,
including `--profile default`; `STELLAR_AGENT_PROFILE` never selects one. The selected profile binds at startup and stays bound; keys are resolved from the
platform keyring that profile names. After connecting, the client issues
`initialize`, then
`tools/list` and `resources/list`. The schemas returned by `tools/list` are the
authoritative argument contract. Prefer them over any example here.

## 1. Core conventions

### The result envelope

Every tool returns the same JSON envelope, with five success-path exceptions:

```json
{ "ok": true, "data": { }, "request_id": "..." }
```

`stellar_toolset_list` returns a bare JSON array. `stellar_dex_trade`,
`stellar_dex_quote`, `stellar_defindex_vault_deposit`, and
`stellar_defindex_vault_withdraw` return a bare object carrying a `status`
field on success; their business errors use the envelope.

Arguments that do not match the tool's input schema return a tool result with
`isError: true`. For a missing field or a field of the wrong type, the text is
`<tool>: the arguments have a missing field or a field of the wrong type or value`.
An unknown argument name refuses before that check, with the text
`<tool>: unknown field "<name>"; allowed fields: <names>` or
`<tool>: unknown field "<name>"; takes no fields`. In the `args` of a toolset
call it refuses the same way, and `<tool>` is the routed tool.
Some refusals use the JSON-RPC error channel instead of the envelope.
Arguments that match the schema but fail a value check, and a `chain_id`
mismatch, return JSON-RPC error -32602. The toolset capability refusals are
JSON-RPC errors too.
`toolset.first_invoke_approval_required` is a JSON-RPC error too, and its error
data carries the `approval_nonce`.

On failure, `ok` is `false` and `error` carries a stable wire `code` (such as
`policy.deny.<reason>`, `policy.approval_required`, or `policy.engine_required`)
instead of `data`. Branch on `ok`; use `code` for control flow, never the human
message. `request_id` correlates the call with the audit log. Every business
error uses this envelope: domain refusals, policy and approval outcomes,
keyring and signing failures, submit failures, and the SEP-53, x402, and DeFi
verbs alike; codes follow a `<family>.<reason>` convention (for example
`sep53.sign_failed`, `nonce.mint_failed`).

The six `stellar_sep43_*` tools use this same standard envelope.
The SEP-43 raw protocol payload, such as `{ address }`, appears inside `data`
on success. Failures use `{ ok: false, error: { code, message } }` with dotted
`sep43.*` codes, including `sep43.invalid_xdr` and `sep43.invalid_network_passphrase`.
All four SEP-43 signing tools refuse mainnet at entry with
`network.mainnet_write_forbidden` and protected testnet with `profile.protected_writes_unavailable`. An RPC
credential failure keeps its own code, such as `auth.keyring_not_found` for a
missing entry. Do
not expect the raw SEP-43 `{ code, message }` numeric-code object at the top
level. See references/protocols.md for the per-tool payloads and the full
wire-code table.

### chain_id

Every tool requires a `chain_id` argument, the CAIP-2 chain id (`stellar:testnet`
or `stellar:mainnet`), that must match the active profile. Exceptions:
`stellar_x402_parse_receipt` and `stellar_toolset_list` take none.
`stellar_signed_intents_list` and `stellar_approval_status` take none and refuse
one as an unknown field. The two SEP-43
read tools make it optional; `stellar_toolset_invoke` accepts an optional `chain_id`
it forwards to the routed tool. The five `stellar_mpp_*` tools reject a `chain_id`
field as unknown and act on the chain of the server's profile.

## 2. Reading account state

Read-only tools never sign. Profile admission and each tool's input prerequisites still apply.

```json
// stellar_balances: native XLM plus optional trustline balances
{ "chain_id": "stellar:testnet", "account_id": "GABC...WXYZ" }
```

`stellar_fee_stats` returns network fee statistics; `stellar_dex_quote` returns an
on-chain Soroswap quote. On testnet, fund a fresh account with `stellar_friendbot`.

`stellar_rules_list` and `stellar_rules_get` read the agent's own context rules,
including spending-limit budget and expiry. Both require an exact `source_account` G-strkey under protection, including protected testnet.
Standard testnet permits omission or null and uses the interop deployer. Invalid sources refuse before full handler dispatch, audit opening and RPC work.
List scans `[0, 50)`; get uses the profile scan bound, default 50, and refuses incomplete scans.
Their `baseline` field reports
`none`, `v1`, `v2`, `unreadable`, or `unknown`. A non-zero rule reporting `none`
refuses every signature until the operator runs `signers list` at the CLI.
A rule reporting `v1` signs the agent's commits through the version 1 projection.
The operator runs `signers refresh` before signer or policy mutations and a
`migrate-verifier` removal. MCP has no tool for either step.
Read budget fields before transfers near a cap. `in_window_spent` and
`remaining_budget` are exact only at `as_of_ledger`. An intervening spend can
make submission fail `SpendingLimitExceeded`. See
[references/smart-accounts.md](references/smart-accounts.md).

## 3. Sending a payment: the two-phase pattern

Fund-moving classic verbs split into a **simulate** call and a **commit** call. This
is the core safe pattern; it also applies to `stellar_create_account` and
`stellar_trustline` (each paired with a `*_commit`).

**Step 1: simulate.** `stellar_pay` builds an unsigned envelope, runs the SEP-29
memo check, and mints a single-use nonce. Nothing is signed.

```json
{
  "chain_id": "stellar:testnet",
  "source": "GABC...WXYZ",
  "destination": "GDEF...UVWX",
  "amount": "10 XLM",
  "asset": "native"
}
```

It returns `envelope_xdr`, `nonce`, and `expires_at_unix_ms`.

**Step 2: commit.** `stellar_pay_commit` re-derives the authoritative
destination, asset, and amount from the envelope, verifies the nonce, signs from
the keyring, and submits.

```json
{
  "chain_id": "stellar:testnet",
  "source": "GABC...WXYZ",
  "destination": "GDEF...UVWX",
  "amount": "10 XLM",
  "asset": "native",
  "nonce": "<from step 1>",
  "expires_at_unix_ms": 0,
  "envelope_xdr": "<from step 1>"
}
```

On success `data` carries `tx_hash` and `ledger`.

### When approval is required

For pay, create-account, trustline, and claim, the simulate call records a pending
approval when policy requires approval for either the simulate tool or its paired
commit tool. It returns an `approval` block with `approval_nonce`, `profile`, and
`chain_id`. A toolset-routed payment also requires operator approval at commit
when the routed payment rule or the outer toolset rule requires approval, or
on standard testnet when no matching first-invoke grant exists. The
handshake:

1. The operator consents out-of-band with `stellar-agent approve --id
   <approval_nonce> --profile <name>` at a terminal, `approve list` / `approve serve` (a local
   web inbox), or `approve serve --remote` (a TLS-protected, passkey-authenticated
   inbox for a device other than the wallet host). On mainnet without a signed
   approval origin, the command and the local inbox take a passkey assertion on
   the local approval page. With one, the command prints the signed approval
   link, and remote approval runs only at that origin. The operator reviews the
   wallet-rendered summary before consenting. See
   `references/approvals-and-audit.md` for all three surfaces.
2. Re-invoke `stellar_pay_commit` with `approval_nonce` added. The wallet
   verifies the approval it recorded, then signs and submits.

MCP mints no attestation. `stellar_approval_status` inspects an approval by its
nonce without consuming it. On `policy.approval_required`, ask the
operator to approve, then retry the commit with `approval_nonce`. Keep that
nonce to yourself: whoever sends it can release the approved action once. Do not invoke
CLI approval yourself or retry blindly.

MPP prepare stops on a denial or error. Otherwise it records a request
if approval is required for prepare or `stellar_mpp_charge_commit`.
Its preview returns the nonce as
`authorization.approval_id`. After the operator approves that nonce,
`stellar_mpp_charge_commit` reads the recorded approval, so you pass no approval nonce.

## 4. Accounts and trustlines

`stellar_create_account` / `stellar_create_account_commit` fund and create a new
account; `stellar_trustline` / `stellar_trustline_commit` add or change a
trustline. `stellar_claim` / `stellar_claim_commit` claim a Stellar claimable
balance the agent already holds the id of, behind claimant/predicate/trustline
guards. All three pairs follow the same two-phase simulate-then-commit pattern as
payments. See `references/cli-reference.md` and `references/mcp-tools.md`.

## 5. Smart-account governance

The wallet manages OpenZeppelin smart accounts: context rules, ed25519
(delegated and first-class external) and WebAuthn passkey signers, quorum
thresholds, verifier/policy WASM-hash pinning, multicall, and an upgrade
timelock. Every signature under a non-zero rule compares its live signer set
with its audit-log baseline and checks executable pins. The operator runs
`signers list` once for `none` and `signers refresh` once for `v1` before
signer or policy mutations or a `migrate-verifier` removal.
A context rule scoped to one contract (`--context call-contract:<C>`) with an
external Ed25519 signer and a spending-limit policy bounds agent delegation.
The operator gives the agent its own key, capped to one contract and a spending
limit, without exposing the account's full authority. These governance features
run under the CLI `smart-account` (alias `sa`) command group and submit through
the smart account. See
`references/smart-accounts.md`.

You can also PROPOSE a new rule yourself via `stellar_rule_create` /
`stellar_rule_create_commit` instead of asking the operator to run the CLI.
You resolve and simulate the definition, but the rule installs only after the
operator attests to the exact definition you proposed. See
`references/mcp-tools.md#agent-proposed-context-rules`.

## 6. DeFi

`stellar_dex_trade` checks the venue allowlist, router WASM pin, and a fresh
quote against the slippage bound before submitting through the smart account.
`stellar_dex_quote` reads a quote without that gate.
`stellar_defindex_vault_deposit` and `stellar_defindex_vault_withdraw` check the
vault WASM pin, upgrade flag, roles, and assets before submission.
Neither path evaluates oracle staleness. See `references/defi.md`.

## 7. Protocols

SEP-7 URI parsing, SEP-10 web auth through the x402 identity gate, SEP-24/6
transfer hand-off, SEP-43 wallet signing (`get_address`, `get_network`, `sign_transaction`, `sign_auth_entry`,
`sign_message`, `sign_and_submit_transaction`), SEP-47/48 contract discovery, and
SEP-53 signed messages. SEP-45 is library-only, with no CLI command or MCP tool.
The wallet also signs x402 v2 Exact Stellar agent payments and testnet
sponsored MPP charges.
Builds with default features carry `mainnet-write`; a `--no-default-features`
build omits it. Both x402 payment tools support approved mainnet payments
in these builds. Authenticated payments bind their SEP-10 identity operation
to the payment approval. MPP uses
`stellar_mpp_charge_prepare` then one `stellar_mpp_charge_commit`; the trusted
host sends the returned credential to the exact bound HTTP or MCP request. See
`references/protocols.md`.

## 8. The wallet's toolsets feature

Separately from this knowledge skill, the wallet has a built-in **toolsets**
feature: a signed, installed package that declares a narrow set of capabilities
the toolset dispatcher routes for an agent. It is the opposite of this skill: it
narrows what the dispatcher routes rather than teaching. It does not restrict the
other tools the server exposes; the operator policy and approvals bound every call.
Drive installed toolsets with `stellar_toolset_list` and `stellar_toolset_invoke`
(a destructive tool). Enabled mainnet setup admits exact payment preparation and
commit actions. See `references/toolsets-feature.md`.

## 9. Safety model

- The operator can halt a profile with `stellar-agent profile halt <name>`, the
  emergency stop. Classic CLI mode and build refusals run first, then network
  and endpoint flags, then the write halt check. Protected profiles refuse RPC
  endpoint flags, including equal values. MCP classic, x402 and toolset payment
  entries check build capability before halt. Calls that reach the halt check
  refuse with `profile.halted` while halted. The
  halt takes effect on the next call of a running server. A halt marker that
  cannot be read refuses with `profile.halt_unreadable`. Read-only tools and
  the resources keep answering, and `mcp-resource://profiles/<name>` reports
  `halted`. On either code, stop and report the message to the operator. Never
  run `stellar-agent profile resume` yourself, and do not retry under another
  profile; the halt is the operator's decision.
- Protected testnet (`protections = "mainnet-equivalent"`, schema version 3)
  requires mainnet checks even in a build without `mainnet-write`. Use the
  full payment flow. If an action returns `profile.protected_writes_unavailable`,
  report it to the operator. Never switch profiles to avoid the refusal.
- Protected testnet V1 initialization authors an actual-chain unsigned draft.
  Enrollment, enablement and consent work in both builds.
  With `--engine noop`, such a profile has no policy and answers only
  non-destructive tools.
- Builds with default features carry `mainnet-write`, and `--version` reports
  the compiled state. The four classic full-mode CLI operations sign `Allow` without
  a passkey ceremony; `RequireApproval` runs one. Setup and policy minimums remain required.
  Classic MCP commits require operator setup; `Allow` signs without an
  approval, and `RequireApproval` needs a verified approval. See
  [profiles and keys](references/profiles-and-keys.md#mainnet-policy-body) and
  [classic MCP authorization](references/mcp-tools.md#classic-mainnet-authorization).
  Mainnet reads retain selection, key-scope, and policy requirements.
  Noop refuses destructive tools on every protected profile with `policy.engine_required`.
  Policy evaluation alone grants no signing authority. Signing and submission
  independently check sealed authorization. Smart-account writes, DeFi, pool
  submission, MPP, generic signing, and toolset rule creation are excluded on
  mainnet.
  Mainnet writes move real funds, and the operator uses the wallet at their
  own risk. Before the first mainnet write of a session, confirm that
  the operator intends mainnet, and suggest a testnet run and a small amount.

- `profile.key_scope_conflict` refuses protected-profile startup or CLI
  reconciliation (mainnet and protected testnet) for shared or invalid key
  scope; standard testnet logs a warning. Do not retry under another profile.
  Follow the named recovery in [troubleshooting](references/troubleshooting.md).
- The submit layer does not trust the declared network. It asks the RPC endpoint
  which network it serves and which protocol it runs, binds the submission to
  that answer, then verifies every signature on the envelope against it. The
  classic payment, sponsored account creation, trustline, claim, and pool paths
  ask the same question before the first read whose answer they sign or gate on,
  after entry admission. They ask on the client that sends; MCP simulate tools
  ask on their own client on testnet and in builds with `mainnet-write`.
  Without that feature, the four classic MCP prepares refuse a mainnet profile
  at entry with `network.mainnet_write_forbidden`, before any endpoint request.
  Eight codes carry those refusals:
  - `network.endpoint_network_mismatch`: the endpoint serves a different
    network than declared.
  - `network.endpoint_identity_unavailable`: the endpoint identity cannot be
    established in time.
  - `network.pre_send_timeout`: the submit layer's identity probe or
    signer-set read did not answer within the 30-second pre-send budget.
    A signed simulation may already have reached the endpoint. Before retrying,
    check operation or receipt status, or signature expiry if neither exists.
  - `network.rpc_credential_refused`: the endpoint answered a request other
    than the send with HTTP 401 or 403, or the stored RPC credential is
    unusable. A send answered that way reports `submission.tx_timeout`.
  - `network.unsupported_protocol_version`: a protected profile probe reports a
    version outside the supported range on its actual chain.
  - `network.envelope_signed_for_mainnet`: a signature fails under the endpoint
    network but verifies under mainnet.
  - `network.envelope_signature_unverifiable`: a signature does not verify.
  - `network.envelope_unsigned`: a required signature set is empty.

  `network.endpoint_not_ready` reports an endpoint that is not healthy, failed a
  bounded ledger read, or whose latest ledger closed more than 60 seconds from
  the host clock. Classic MCP prepares and commits, CLI `pay`, `claim`,
  sponsored `accounts create`, and `trustline`, and both x402 payment tools
  check this before operating reads, SEP-10/admission, and signing (and
  protected/mainnet x402 can also return it on an in-budget post-sign headroom
  read error before transmission or exposure). Report the reason to the
  operator; do not switch to a different endpoint on your own.

  `network.witness_unavailable` separately reports an unavailable required oracle
  witness for all four classic MCP commits and CLI `pay`, `claim`, sponsored
  `accounts create`, `trustline`, and sending `pool init` paths. The x402
  payment tools are covered by a second simulation on the oracle, which
  simulates and compares the same unsigned transfer before the payer signs.
  Protected x402 witnesses use the signed policy's threshold, which a profile
  threshold can only lower.
  Opaque staged envelopes and the SEP-43 signing tools remain uncovered.
  `fees.percentile_exceeds_cap` and
  `validation.classic_fee_cap_required` report the classic fee cap.
  See references/troubleshooting.md.
- These tools refuse `stellar:mainnet` at handler entry with
  `network.mainnet_write_forbidden`, before the policy gate. The refusal holds
  in every build, except for the six tools named after the list:
  - the sign-only tools: the SEP-43 sign verbs, SEP-53 `sign_message`, and the
    two x402 payment tools;
  - `stellar_sep43_sign_and_submit_transaction` and the DeFi tools;
  - the commit tools and `stellar_rule_create_commit`.

  Both x402 payment tools, `stellar_x402_create_payment` and
  `stellar_x402_authenticated_payment`, and the four classic commits depend on
  the feature. With the feature off, they refuse at entry with the same code.
  Builds with the feature on admit them after setup, as
  [classic MCP authorization](references/mcp-tools.md#classic-mainnet-authorization)
  describes. Enabled setup also admits the exact toolset payment pair; toolset
  rule creation remains excluded. On an admitted protected server, an x402 payment
  under Allow returns the payment in one call. Under RequireApproval it takes
  two calls.
- In builds without `mainnet-write`, the four classic prepare tools also refuse
  a mainnet profile at entry with `network.mainnet_write_forbidden`, before
  endpoint requests, key access, or state writes.
- The four MPP write tools refuse mainnet with `network.mainnet_write_forbidden`
  and protected testnet with `profile.protected_writes_unavailable`.
  `stellar_mpp_authorization_status` refuses mainnet with `mpp.network_forbidden`. Branch on all four codes,
  `network.mainnet_write_forbidden`, `network.protected_write_refused`,
  `policy.engine_required`, and
  `mpp.network_forbidden`, when handling a mainnet refusal.
- Raw argument values are never written to the audit log, only key names.
  Typed value events retain each leg's amount, asset, and redacted destination. The
  operator verifies the chain with
  `stellar-agent audit verify <LOG_PATH> --profile <NAME>`.

See `references/security.md` and `references/approvals-and-audit.md`.

## Reference Documentation

- [CLI reference](./references/cli-reference.md): the full `stellar-agent` command surface
- [MCP tools](./references/mcp-tools.md): the `stellar-agent-mcp` tool catalog with arguments
- [Profiles and keys](./references/profiles-and-keys.md): profile schema, the keyring, key rotation
- [Approvals and audit](./references/approvals-and-audit.md): policy engine, the approval spine, the audit log
- [Smart accounts](./references/smart-accounts.md): OpenZeppelin governance, with rules, signers, passkeys, timelock, multicall
- [DeFi](./references/defi.md): Soroswap, DeFindex, and the channel pool
- [Protocols](./references/protocols.md): SEP coverage and x402 agent payments
- [Toolsets feature](./references/toolsets-feature.md): the wallet's capability-isolation packages
- [Troubleshooting](./references/troubleshooting.md): wire and error codes
- [Security](./references/security.md): the security model and safe operation

## Common Pitfalls

**Amounts are strings, not numbers.** Pass `"amount": "10 XLM"` (a decimal string
with a unit), not a JSON number. `asset` is `"native"` or `"XLM"` for XLM, or
`"CODE:GISSUER..."` for a credit asset.

```json
// WRONG: numeric amount loses precision and is rejected
{ "amount": 10, "asset": "native" }
// CORRECT
{ "amount": "10 XLM", "asset": "native" }
```

**Build does not move funds; commit does.** `stellar_pay` only simulates and mints
a nonce. It signs nothing. Funds move only when `stellar_pay_commit` succeeds.
Do not treat a successful `stellar_pay` as a sent payment.

**The signing candidate is authoritative at commit.** On protected profiles,
canonical `stellar_pay_commit` rebuilds from stored intent and evaluates the candidate's
decoded arguments. Envelope-only commits decode the presented envelope.
Altered commits are refused. An early policy or envelope-divergence
refusal returns before submission audit recording.

**Each build mints a fresh single-use nonce.** Envelope-only and canonical
toolset commits verify the original invocation nonce before signing.
Direct canonical commits on protected profiles need no nonce. Keep the business ID when
checking or retrying a retained operation; a replay creates no second payment.

**An MPP credential is one-shot.** Never retry MPP commit, replace its stored
terms, switch transport, or create an x402/classic fallback after an ambiguous
result. Query `stellar_mpp_authorization_status`, record the host receipt, and
reconcile the transaction. Keep credential and receipt values out of logs.

**`policy.approval_required` is not a transient error.** It means the operator
must approve. Retrying the commit before that, or without `approval_nonce`, will
keep failing.

**Mainnet actions require operator setup and approval.** Mainnet consent
requires a verified passkey assertion from an approval credential in the
owner-signed policy. The operator approves through the local browser or at
the signed approval origin.
Never attempt the approval yourself. The version marker
reports compiled state. `network.mainnet_write_forbidden` identifies an excluded
operation, a feature-off build, or a missing mainnet context.
`network.protected_write_refused` identifies a missing or changed engine,
policy, enablement, or profile context. Resolver gaps
use `network.protected_authorization_refused`. Policy denials retain `policy.deny.*`,
and balance floor denials retain `account.*`.
Report authorization refusal to the operator. Do not switch networks. A retry
needs fresh preparation and approval. Restart MCP after enablement or policy
signing; stale startup bindings report the restart requirement.

**The endpoint binds the network.** In builds without `mainnet-write`, the four
classic prepares refuse a mainnet profile at entry with
`network.mainnet_write_forbidden`, before endpoint requests, key access, or
state writes.
On testnet and in builds with `mainnet-write`, prepare and commit probe the
client before its first action read. Submission checks it again before send. A network
mismatch uses `network.endpoint_network_mismatch`; unavailable identity uses
`network.endpoint_identity_unavailable`, including a standalone prepare or
commit probe timeout. Inside submission, identity and signer-set reads share
a fresh 30-second pre-send budget. Exhausting it returns
`network.pre_send_timeout` before transaction submission. On authorized submission,
an earlier signed send-by deadline ends it first with
`network.protected_authorization_refused`. The authorization resolver's
separate probe timeout also returns `network.protected_authorization_refused`.
Before authorization resolution, a readiness check or source-account read that
exceeds its readiness deadline returns `network.endpoint_not_ready`.
The authorization resolver maps failed floor readiness or account reads
to `network.protected_authorization_refused`. A prepare refuses an endpoint that is
not healthy or not current with `network.endpoint_not_ready`, and its result
names the observed ledger as `operational`. Credential refusals use
`network.rpc_credential_refused`. Protected profile probes require protocol 29 or 30.
Standard testnet and matching custom-passphrase probes warn outside this range.
Signatures must verify under the endpoint network. See
[network-binding codes](references/troubleshooting.md#network-binding-codes-submit-layer).
A submission timeout requires reconciliation, not a new payment attempt.

**Branch on `ok` and the error `code`, not the message.** The human message text
is not a stable contract; the wire `code` is.

**The toolsets feature is not this skill.** `stellar_toolset_list` /
`stellar_toolset_invoke` drive the wallet's capability packages, which narrow what
the toolset dispatcher routes; they are not downloadable knowledge like this skill.
