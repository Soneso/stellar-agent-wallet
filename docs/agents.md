# Driving the wallet from an AI agent

See [Mainnet configurations and scope](getting-started.md#mainnet-configurations-and-scope)
for build configuration, admitted operations, and exclusions.

This guide is for an engineer wiring the Stellar Agent Wallet into an AI agent
runtime. It covers how an agent connects, the call patterns that keep funds safe,
and how operator approval fits in.

An agent talks to the wallet through the **MCP server** (`stellar-agent-mcp`),
which exposes wallet capabilities as MCP tools over stdio. A human **operator**
uses the `stellar-agent` CLI for setup, key custody, and approvals. The two share
policy-engine, approval, and audit primitives. Their handlers determine policy
coverage: MCP balance reads pass through policy, while CLI balance reads fetch
account state directly.

For the full tool catalog see [mcp.md](mcp.md); for the guardrail model see
[concepts.md](concepts.md); for signed toolsets see [toolsets.md](toolsets.md).

## The two roles

| Role | Surface | Does |
|---|---|---|
| Agent | MCP tools over stdio | Reads state, builds and submits transactions, invokes installed toolsets. |
| Operator | `stellar-agent` CLI | Creates profiles, holds keys in the platform keyring, approves gated actions, verifies the audit log. |

MCP tools return no signing keys and expose no operator approval command.
Signing keys live in the operator's platform keyring; the operator approves
requests in a trusted context. An agent with shell access has additional
authority, described in [Coding agents with a shell](#coding-agents-with-a-shell).

## Connect the MCP server

The client spawns the binary as a subprocess and exchanges JSON-RPC over its
stdin/stdout. A generic client stanza:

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

The server resolves its profile from `--profile <NAME>`, then
`STELLAR_AGENT_PROFILE`, then the name `default`; pass
`"args": ["--profile", "alice"]` to bind it to a different one. Keys are
resolved from the platform keyring named by that profile. After connecting, the
client issues `initialize` or `server/discover`, then
`tools/list` and `resources/list`. The tool schemas returned by `tools/list` are
the authoritative argument contract. Prefer them over any example here. See
[mcp.md](mcp.md#configuring-an-mcp-client) for startup details and the resources
the server exposes.

## Every call carries `chain_id`

Every tool requires a `chain_id` argument (the CAIP-2 chain id, e.g.
`stellar:testnet`) that must match the active profile. `stellar_x402_parse_receipt`
and `stellar_toolset_list` take none, and the two SEP-43 read tools make it
optional. The five `stellar_mpp_*` tools, `stellar_approval_status`, and
`stellar_signed_intents_list` reject a `chain_id` field as unknown;
they act on the chain of the profile the server was started with. `stellar_toolset_invoke` accepts an optional `chain_id` that it forwards
to the routed tool, which may itself require it (a routed `stellar_balances` or
`stellar_pay` does). A mismatch is
refused before signing. On testnet and in builds with `mainnet-write`, the
classic simulate tools read the endpoint and accounts before checking the
argument. Commit tools do those reads after entry admission.
In builds without `mainnet-write`, the four classic prepares refuse a mainnet
profile at entry with `network.mainnet_write_forbidden`, before endpoint
requests, key access, or state writes.

## The result envelope

Every tool returns the same JSON envelope, with five success-path exceptions:

```json
{ "ok": true, "data": { }, "request_id": "..." }
```

`stellar_toolset_list` returns a bare JSON array. `stellar_dex_trade`,
`stellar_dex_quote`, `stellar_defindex_vault_deposit`, and
`stellar_defindex_vault_withdraw` return a bare object carrying a `status`
field on success. Their business errors use the envelope.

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
`policy.deny.<reason>` or `policy.approval_required`) instead of `data`. Branch on
`ok`; use `code` for control flow, not the human message. The `request_id`
correlates the call with the audit log.

Three codes carry an `error.details` object as well: `submission.tx_timeout`,
`submission.tx_already_submitted` and `submission.hash_mismatch`. Each reports
a submission whose outcome is unknown, and resolving one needs the full
transaction hash that the message redacts. `details` carries that hash and the
verb or tool that reconciles it. No other code carries `details`, and the field
is absent from the envelope when it is not set.

A `submission.tx_timeout` submission may still apply, whether the deadline
passed or a transport failure struck during or after the send. Settle it by
passing `details.tx_hash` to `stellar_transaction_status` (or
`stellar-agent tx status`), and never resubmit: no recovery path sends a
transaction again.

Unknown-submission details include `recovery.reason: "RecoveryRequired"`
and `recovery.next_action: "TargetedStatus"`. A finite envelope bound supplies
`earliest_retry_ms`, exactly six seconds after maxTime in Unix milliseconds.
Otherwise the time is absent and `retry_time_unavailable` names `MissingBound`
or `Overflow`. On mainnet, a pre-sign `submission.tx_already_submitted` refusal
for an unresolved source and sequence carries only the blocking owner's
`details.tx_hash` (including an owner without a receipt), omits `envelope_hash`
and `earliest_retry_ms`, and sets `retry_time_unavailable: "MissingBound"`.
This guidance grants no resubmission or successor permission.

Status of a managed mainnet or protected testnet attempt returns `recovery` with
each attempt's typed `result`, `class`, `earliest_retry_ms` and `next_action`. Call status
again at the reported time. After `next_action: "RetryRecovery"`, or to start
a stopped attempt's run early, pass `retry_recovery: true` (CLI
`--retry-recovery`). That request starts one bounded evidence run and never
resubmits.

## Tool shapes

Each tool is read-only, signs without submitting, or signs and submits; the
[catalog](mcp.md#tool-catalog) marks every tool so the classification stays in
one place. Every tool except `stellar_dex_quote`, `stellar_x402_parse_receipt`,
and the three MPP record and status tools passes the policy gate. The
sign-and-submit tools also send the transaction: the two-phase payment verbs,
the DeFi tools, and `stellar_sep43_sign_and_submit_transaction`. Read-only
tools change no wallet state. The sign-without-submit tools are the other
SEP-43 signing tools, `stellar_sep53_sign_message`, and both x402 payment
tools. They return a signature the caller forwards elsewhere.

## The two-phase signing pattern

Fund-moving classic verbs split into a **simulate** call and a **commit**
call. This is the core safe pattern; follow it for `stellar_pay`,
`stellar_create_account`, `stellar_trustline`, and `stellar_claim` (each paired
with a `*_commit`).

1. Simulate: Call `stellar_pay` with the payment fields. It builds an unsigned
   envelope, runs the SEP-29 memo check, mints a single-use nonce, and returns
   `envelope_xdr`, `nonce`, and `expires_at_unix_ms`. Nothing is signed.

   ```json
   {
     "chain_id": "stellar:testnet",
     "source": "GABC...",
     "destination": "GDEF...",
     "amount": "10 XLM",
     "asset": "native"
   }
   ```

2. Commit: Call `stellar_pay_commit` with the same payment fields, without
   `fee`, plus the `nonce`, `expires_at_unix_ms`, and `envelope_xdr` from step 1. The wallet
   re-derives the authoritative destination, asset, and amount from the envelope
   (never from re-supplied arguments), verifies the nonce, signs from the
   keyring, and submits. On success `data` carries `tx_hash` and `ledger`.
   On a protected profile, including toolset commits, a primary-only success response is an
   observation: the receipt stays `pending` without a final ledger and the
   operation stays `sent_outcome_unknown` until checked `stellar_transaction_status`
   recovery establishes the outcome.
   On a protected profile, pass the same `business_id` to the build call and the commit
   call; another id refuses with `operation.business_id_mismatch`.

If the policy engine allows the action outright, the commit signs and submits
directly. If it returns `RequireApproval`, the commit is held until the operator
approves. See below.

## When approval is required

A `RequireApproval` verdict routes through the operator. A V1 policy rule
returns it. For a toolset-routed payment, the routed payment rule or the outer
toolset rule can return it. Under a composed `Allow`, a toolset-routed payment
with a current first-invoke grant submits without another approval. The
handshake:

1. The simulate call returns an `approval` block carrying an
   `approval_nonce` instead of executing. A toolset-routed `stellar_pay_commit`
   that requires approval and carries no `approval_nonce` queues the approval.
   It answers `policy.approval_required` with the same block in
   `error.details.approval`.
2. The operator runs `stellar-agent approve --id <approval_nonce> --profile <name>` in a trusted
   context and reviews the wallet-rendered summary. On standard testnet the operator
   consents at the terminal. On protected profiles the operator completes a passkey
   ceremony with a credential from the owner-signed policy. The wallet
   records an attestation bound to that exact envelope.
3. The agent re-invokes the commit with `approval_nonce` added. On standard
   testnet the wallet verifies the recorded attestation with its keyring-held
   key. On a protected profile it verifies the recorded passkey consent under
   the current signed policy. It then signs and submits.

An agent limited to MCP cannot mint the attestation; the approval key stays in
the operator's keyring.
A commit that reaches the gate without a valid approval is refused with
`policy.approval_required` (the same envelope whether the approval is absent,
altered, or expired, so a caller learns nothing from the failure).
A live rejection returns `policy.approval_rejected`. An approval held
by a submission receipt returns `policy.approval_consumed`. So does a live
consumed approval on standard testnet, or a proof of another operation on a
protected profile. On a protected profile, a revoked approval returns
`approval.revoked`, and a verified approval whose queued consent row has no
exact Delivered evidence returns `approval.consent_undelivered`. Treat
`policy.approval_required` as "ask the operator to approve, then retry the commit"
and never as a transient error to retry blindly.
Call `stellar_approval_status` with `approval_id` to read the approval's state.
The call consumes nothing and grants no signing authority.
Keep the approval nonce to yourself: whoever sends it can release the approved
action once, and receives the signature of a SEP-43 call or the payload of an
x402 payment.

## Mainnet actions and refusal recovery

Default builds enable the `mainnet-write` feature. The server admits
`stellar_pay_commit`, `stellar_claim_commit`, `stellar_create_account_commit`,
and `stellar_trustline_commit` after operator setup. An Allow rule signs
without an approval, and a RequireApproval rule needs a verified approval;
neither overrides a denial. Both prepare and commit names need policy rules.

The operator enrolls identities, runs `profile enable-mainnet`, completes the
v2 policy, and runs `profile sign-policy`. Restart the MCP server afterward.
A stale startup binding reports `network.protected_write_refused` with
`enablement or policy changed, restart the server`. Missing startup authority
uses the same code and names its missing prerequisite. Unsupported tools and
contexts on mainnet use `network.mainnet_write_forbidden`. The version marker reports compiled state, not setup completion.

See [Policy and setup diagnostics](profiles.md#policy-and-setup-diagnostics)
for the codes of a CLI policy engine that cannot be built.
Evaluation failure uses `policy.engine_required`; unknown decisions use
`policy.unexpected_decision`. An accounting error keeps
`policy.accounting_invalid` or `policy.accounting_overflow`.
Policy denials retain `policy.deny.*`. A balance floor denial retains
`account.unread`, `account.stale`, or `account.floor_refused`.

After `network.protected_authorization_refused`, report the refusal to the operator.
Do not switch networks. A retry requires fresh preparation and fresh approval.
The operator reads the failed check in the `precondition` field of the warn-level
log entry `protected authorization refused`.

The CLI words its refusals by stage; see
[Mainnet write behavior](cli-reference/index.md#mainnet-write-behavior).
Classic MCP uses
`the protected write was refused before submission; nothing was sent`.
A submission timeout has an unknown outcome. Reconcile it with
`stellar_transaction_status`; do not apply authorization-refusal retry guidance.

## Using installed toolsets

A [toolset](toolsets.md) declares a narrow set of capabilities that the toolset
dispatcher routes for the agent. It narrows only the dispatcher's routes, not the
other tools of the server, and the `toolset` argument is yours to choose; the
operator policy and approvals bound every call. Two tools drive them:

- `stellar_toolset_list`: enumerate installed toolsets and their invocable actions.
- `stellar_toolset_invoke`: run a named action, routed through capability
  enforcement to a trusted tool.

```json
{
  "toolset": "balance-reporter",
  "action": "stellar_balances",
  "chain_id": "stellar:testnet",
  "args": { "account_id": "GABC..." }
}
```

No signing, key, or policy tool is reachable through an ungated capability, so
an `action` naming one returns `toolset.unknown_action`. A toolset whose pin
record does not verify returns `toolset.pin_unverifiable`; the operator
uninstalls and installs it again. `stellar_toolset_invoke` is a destructive tool.
On an enabled mainnet profile it admits only exact `stellar_pay` and
`stellar_pay_commit` actions, and other mainnet actions refuse. Two signing-adjacent
capabilities route through the gated path: `sign-payment` reaches
`stellar_pay_commit`, and `sign-rule-create` reaches `stellar_rule_create_commit`
(agent-proposed context rules). Each is guarded by a first-invoke gate. The
first use with no matching grant on standard testnet returns the JSON-RPC error
`toolset.first_invoke_approval_required` with a nonce for the operator to approve.
On a profile with mainnet protections a payment without a grant answers the business
code `toolset.first_invoke_unavailable`, and nothing is queued.
A `sign-payment` commit also needs a per-action approval when the routed payment
rule or the outer toolset rule requires approval. To drive a payment, invoke `action: "stellar_pay"`
to build the envelope, then `action: "stellar_pay_commit"`. Its `args` carry the
same `chain_id`, `source`, `destination`, `asset`, and amount as the build. They
also carry the `envelope_xdr`, `nonce`, and `expires_at_unix_ms` that the build
returned. See
[toolsets.md](toolsets.md) and the runnable [examples](../examples/toolsets/README.md).

## Agent-payments (x402)

The wallet signs x402 v2 Exact Stellar payments without submitting:
`stellar_x402_create_payment` constructs and signs a `PAYMENT-SIGNATURE` from a
`PaymentRequirements` object; `stellar_x402_authenticated_payment` adds a SEP-10
identity gate against a `home_domain` first; `stellar_x402_parse_receipt` decodes
the settlement receipt. See [protocols.md](protocols.md) for the flow.

Under RequireApproval, call either payment tool without `approval_nonce` to obtain pending approval.
After the operator approves, repeat the same request with `approval_nonce`.
On a protected profile both calls carry the same `business_id`.
Keep the authenticated home domain unchanged. Mainnet Allow without proof pays in one call; a supplied proof must verify.
Supply `approval_nonce` when the policy requires approval, on either network.
See [x402](mcp.md#x402) for the approval rules.

## Sponsored MPP charges

For an MPP Payment challenge, call `stellar_mpp_charge_prepare` with the exact
HTTP or MCP request context. Prepare checks its own policy and then
the commit policy. A denial or error stops preparation. Otherwise, either
rule can require a pending approval. Review the returned preview and nonce. If approval
is required, wait for the operator; then call `stellar_mpp_charge_commit` once
with only the authorization ID and returned nonce fields. Deliver the resulting
credential only through the trusted host to the exact bound request.

Never retry commit, alter terms, switch transports, route MPP through a toolset,
or create an x402/classic-payment fallback after an ambiguous result. Use
`stellar_mpp_authorization_status`, record a host receipt, and reconcile the
server transaction instead. The complete testnet-only workflow is in
[Agent payments with MPP](agent-payments.md).

## Coding agents with a shell

A process that runs as the operator's OS user holds the operator's authority.
Through the CLI it can re-enroll the owner key of an installation that holds no
owner continuity records, a policy pin or an enablement nonce, and then
sign a policy of its own. With direct access to files and keyring entries it can
delete the halt marker, and on Linux and Windows read the keyring entries. The
wallet does not distinguish such a process from the operator.

An MCP-only host reaches only wallet tools: signed policy applies where
evaluated, approval separates agent and operator, and the halt and audit log
hold. The MCP server exposes paired request and commit tools over the core the
CLI also uses.
On standard testnet, CLI approval checks the local OS identity; it reads consent from
standard input or `--yes` and does not establish that a human confirmed. On
mainnet it refuses `--yes` and terminal input and runs the passkey ceremony,
which requires a verified passkey assertion from an approval credential in the
owner-signed policy.

Delegated execution runs through the CLI's operator authority under the agent
key's on-chain rules. Other signing paths have distinct policy and
pending-approval checks; see
[CLI signing coverage](../skills/stellar-agent-wallet/references/cli-reference.md#signing-and-approval-coverage).
Without `per_tx_cap`, an `approval_above` rule has no per-payment ceiling;
period caps still deny.

Every transaction-signing or submitting verb checks the halt marker, including
smart-account governance, deployment, and `pool init`.
Reads, key, policy, and approval ceremonies, and CLI state recording and
reconciliation stay usable; see [Halt marker](profiles.md#halt-marker).
Audit events carry request IDs that connect related rows; see the
[hash-chained audit log](concepts.md#the-hash-chained-audit-log).

Current limits of the OS-user boundary:

- Owner key re-enrollment needs no previous seed while the installation holds
  no owner continuity records. Replacing an owner protected by these records
  requires a policy signed by the new owner with a rotation statement signed by
  the pinned owner.
- The profile's `[policy] engine` must match its owner-signed V2 policy selector
  when an owner is enrolled. An omitted signed selector means `v1`.
  Switching either direction requires `profile sign-policy --secret-env <VAR>`,
  followed by the matching profile edit and an MCP restart.
  A mismatch refuses with `policy.engine_selection_unsigned`.
  The profile's `policy_owner_key_id` field remains unsigned.
- The halt marker has no MAC.
- `profile reset-window-state` requires the owner's signature whenever a pin
  or enrolled owner exists, including testnet and nonce-free mainnet profiles.
  Supply `--owner-secret-env <VAR>` with the pinned owner's seed, or the
  enrolled owner's seed when no pin exists. Only genuine ownerless state
  permits unsigned reset. Unreadable authority refuses.
- These rules bind the wallet's commands. Deleting or rewriting the pin, the
  enablement nonce, or the owner entry outside the wallet rests on the platform
  keyring.
- Same-user processes can read keyring entries on Linux (Secret Service) and
  Windows (Credential Manager). With the `headless-env` backend, any process that
  can read `STELLAR_AGENT_HEADLESS_KEYRING_KEY` can decrypt every entry, on any
  platform.

**Default permission prompts.** Review the pending request before permitting
CLI approval. Shell prompts are a guard rail for a cooperative agent, not a
boundary.

**Deny rules.** Use MCP for agent actions and a separate operator approval
surface. The rules below are Claude Code `permissions.deny` settings, which
apply in every permission mode. Other hosts need their own equivalent.
The list covers authority, keys,
policy state, the mainnet signer and installation bindings, and `pool init`.
Only `pool init` signs transactions with the agent's enrolled MCP signer
without evaluating wallet policy; it creates channel accounts with sponsored
reserves and zero starting balances.

```json
{
  "permissions": {
    "deny": [
      "Bash(stellar-agent approve *)",
      "Bash(stellar agent approve *)",
      "Bash(stellar-agent profile resume *)",
      "Bash(stellar agent profile resume *)",
      "Bash(stellar-agent profile enroll-signer *)",
      "Bash(stellar agent profile enroll-signer *)",
      "Bash(stellar-agent profile enroll-owner-key *)",
      "Bash(stellar agent profile enroll-owner-key *)",
      "Bash(stellar-agent profile bind-signer *)",
      "Bash(stellar agent profile bind-signer *)",
      "Bash(stellar-agent profile enable-protections *)",
      "Bash(stellar agent profile enable-protections *)",
      "Bash(stellar-agent profile enable-mainnet *)",
      "Bash(stellar agent profile enable-mainnet *)",
      "Bash(stellar-agent profile enroll-rpc-credential *)",
      "Bash(stellar agent profile enroll-rpc-credential *)",
      "Bash(stellar-agent profile sign-policy *)",
      "Bash(stellar agent profile sign-policy *)",
      "Bash(stellar-agent profile rotate-nonce-key *)",
      "Bash(stellar agent profile rotate-nonce-key *)",
      "Bash(stellar-agent profile rotate-attestation-key *)",
      "Bash(stellar agent profile rotate-attestation-key *)",
      "Bash(stellar-agent profile rotate-audit-key *)",
      "Bash(stellar agent profile rotate-audit-key *)",
      "Bash(stellar-agent profile rotate-counterparty-key *)",
      "Bash(stellar agent profile rotate-counterparty-key *)",
      "Bash(stellar-agent counterparty rotate-hmac-key *)",
      "Bash(stellar agent counterparty rotate-hmac-key *)",
      "Bash(stellar-agent profile rotate-policy-state-key *)",
      "Bash(stellar agent profile rotate-policy-state-key *)",
      "Bash(stellar-agent profile reset-window-state *)",
      "Bash(stellar agent profile reset-window-state *)",
      "Bash(stellar-agent profile reset-mpp-state *)",
      "Bash(stellar agent profile reset-mpp-state *)",
      "Bash(stellar-agent pool init *)",
      "Bash(stellar agent pool init *)",
      "Bash(stellar-agent credentials add-passkey *)",
      "Bash(stellar agent credentials add-passkey *)",
      "Bash(stellar-agent credentials delete *)",
      "Bash(stellar agent credentials delete *)",
      "Bash(stellar-agent audit reanchor *)",
      "Bash(stellar agent audit reanchor *)",
      "Bash(stellar-agent toolsets install *)",
      "Bash(stellar agent toolsets install *)",
      "Bash(stellar-agent toolsets uninstall *)",
      "Bash(stellar agent toolsets uninstall *)"
    ]
  }
}
```

Absolute paths such as `~/.cargo/bin/stellar-agent` and shell wrappers such as
`sh -c` can escape these prefixes. `profile halt` stays allowed.

**Bypass permissions.** With `bypassPermissions`, the deny list is the only
permission-rule guard rail, and it still applies. A denying `PreToolUse` hook
also blocks in every mode.

## Operating safely

- Branch on `ok` and the error `code`, not the human message.
- Expect `policy.deny.*`, `policy.approval_required`, and `policy.engine_required`
  as normal control flow, not failures to retry.
- Never try to get under a limit by re-submitting a commit with altered amounts;
  the gate matches the authoritative envelope. Audit rows come from explicit
  submission, signing, approval, key-management, and lifecycle events; early
  refusals do not automatically write a row.
- The operator verifies the tamper-evident log with
  `stellar-agent audit verify <LOG_PATH> --profile <NAME>`.
  Raw argument values are never logged; only key names are. Typed event fields do
  keep data: a value-moving row records each leg's amount, asset, and redacted
  destination.
- A commit/submit tool refuses `audit.chain_key_unavailable` if the profile's audit
  chain-root key was never minted (such as a migrated profile, before the operator runs
  `rotate-audit-key`). This is an operator setup gap, not agent misuse: report the
  error back and stop retrying until the operator has minted the key.

## Retained smart-account charges

A bounded invocation charge closes when a later policy check or admission witnesses both profile endpoints above every authorization and envelope bound.

An unavailable observation leaves retained charges unchanged while the policy check continues. Read-only tools and preparation requests do not acquire charge closure witnesses. The preparation of an MPP charge does, before its policy check.

Call `stellar_signed_intents_list` to see open and retained charges and the reset requirements. [Retained smart-account charges](concepts.md#retained-smart-account-charges) gives the closure and reset rules. [The profile reference](profiles.md#retained-smart-account-charges) names the endpoints that authorize closure.

### Mainnet receipt finality and sequence ownership

For `pay`, `claim`, `trustline` and sponsored `accounts create`, including their direct MCP commits and toolset payment commits, a primary SUCCESS is an observation. CLI exit 0 and MCP `ok:true`, transaction hash and ledger retain their transport meaning. The receipt stays Pending without a final ledger and the operation remains outcome unknown until checked paired evidence establishes the outcome. Preparation alone neither signs nor submits.

A new operation at an unresolved source and sequence refuses before signing with `submission.tx_already_submitted`. `error.details.tx_hash` names the blocking transaction, including an owner whose receipt was never written. The refusal supplies no losing envelope hash, retry hint or execution bound. Inspect that blocking hash with `stellar-agent tx status <HASH>` or `stellar_transaction_status`. Another source or sequence remains eligible under existing authorization and budget checks.

Status reports `UNKNOWN` for every wallet-owned mainnet subject without a checked decision, even without enablement or retained attempts. Recovery still requires verified enablement, its existing due time and matching paired evidence. Missing authenticated history retains the hold and requires recovery of that evidence. Operator clear permanently cancels its business operation; checked recovery of its unknown exposure remains available without permitting retry under that business ID. Neither clear nor accounting expiry proves sequence release. A sequence-only release creates no outcome or refund. Standard-testnet behavior and feature-off mainnet refusal are unchanged.
