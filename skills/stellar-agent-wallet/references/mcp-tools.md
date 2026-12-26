# MCP tools

Both builds verify protected version 2 policy minimums and selected installation
bindings. Enabled mainnet starts with read access when `mainnet-write` is off.
Its writes refuse with `network.mainnet_write_forbidden`.
Protected testnet applies mainnet checks to payments (including toolset
payments), direct claims, account creation, trustline changes, x402
and settlement in both builds. [Unsupported writes](https://github.com/Soneso/stellar-agent-wallet/blob/main/docs/profiles.md#unsupported-writes-on-protected-testnet)
return `profile.protected_writes_unavailable`. If a standard server finds that
the stored profile now has mainnet protections, it returns
`profile.protections_enablement_invalid`. Restart the server with the updated profile.

See [Mainnet configurations and scope](https://github.com/Soneso/stellar-agent-wallet/blob/main/docs/getting-started.md#mainnet-configurations-and-scope)
for build configuration, admitted operations, and exclusions. Per tool on
`stellar:mainnet`:

- The sign-only tools are `stellar_sep43_sign_transaction`,
  `stellar_sep43_sign_auth_entry`, `stellar_sep43_sign_message`,
  `stellar_sep53_sign_message`, `stellar_x402_create_payment`, and
  `stellar_x402_authenticated_payment`.
- The tools that sign and submit are `stellar_sep43_sign_and_submit_transaction`
  and the DeFi tools `stellar_defindex_vault_deposit`,
  `stellar_defindex_vault_withdraw`, and `stellar_dex_trade`. The commit tools
  `stellar_pay_commit`, `stellar_claim_commit`, `stellar_create_account_commit`,
  `stellar_trustline_commit`, and `stellar_rule_create_commit` also sign and
  submit.
- Every tool named above refuses at handler entry with
  `network.mainnet_write_forbidden` in every build, except both x402 payment
  tools and the four classic commits.
  Builds with default features carry `mainnet-write`; a
  `--no-default-features` build omits it. These builds admit the four classic commits and both x402
  payment tools after setup. With the feature off, these tools refuse mainnet
  at entry with the same code.
- In builds without `mainnet-write`, the four classic prepare tools also refuse
  a mainnet profile at entry with `network.mainnet_write_forbidden`, before
  endpoint requests, key access, or state writes.
- On mainnet, `stellar_toolset_invoke` admits only its exact `stellar_pay` and
  `stellar_pay_commit` actions, after the same setup. Both rule creation
  actions and all other non-payment signing actions refuse with
  `network.mainnet_write_forbidden` before the dispatcher's policy gate.
  Remaining actions reach that gate and refuse even if the gate allows them.
  A mainnet rule that names `stellar_toolset_invoke` must meet the payment minimums.
  That outer rule composes with the routed payment policy.

The `stellar-agent-mcp` server exposes the Stellar Agent Wallet to an MCP client
over JSON-RPC on stdio. It presents wallet capabilities as MCP tools so an AI
assistant can read account state and submit Stellar transactions through the same
policy engine, operator-approval spine, and tamper-evident audit log that back
the `stellar-agent` CLI. Each surface determines its policy coverage: MCP
balance reads evaluate policy, while CLI balance reads fetch account state directly.

This file documents the tool catalog: each tool name, purpose, gating, and
arguments. For the gating model itself (policy engines, the mainnet-write gate,
approval attestations) see `./approvals-and-audit.md` and `./security.md`.

## Transport and identity

- One process: the `stellar-agent-mcp` binary. It serves one profile, selected
  by `--profile <NAME>`, then `STELLAR_AGENT_PROFILE`, then the name `default`,
  and bound for the life of the process. A mainnet profile or a protected
  testnet profile loads only with `--profile <NAME>`; the environment variable
  and the `default` fallback never select it. Everything else comes from that
  profile: network, protection level, keyring coordinates, and policy engine.
  The server also accepts `--help` and `--version`; any other argument exits
  with usage code 2.
- Transport: MCP JSON-RPC over stdio (newline-delimited). `stdout` is the
  protocol wire; logs go to `stderr` (already redacted). The transport enforces a
  1 MiB maximum length on each line in both directions. A reply over it is
  replaced with a `-32603` error with the same `id`, or without the `id` if that
  does not fit; the call may have taken effect, so do not repeat it blindly.
  An empty line, or one that holds only `\r`, is skipped. A line that is not a JSON-RPC message, or one over the 1 MiB limit,
  is answered with a JSON-RPC `-32700` error without an `id`, and the session
  continues. A line that is not a JSON-RPC message and holds a `method` the
  server does not know and no `id` is skipped without an answer. There is no
  HTTP or SSE transport.
- A canceled request gets no reply if the reply was not ready, and the call runs
  on. Neither the end of the input nor a shutdown guarantees that a running call
  finishes. For a submission whose transaction hash or business ID you know, use
  `stellar_transaction_status`.
- Protocol version: the server offers `2024-11-05`, `2025-03-26`, `2025-06-18`,
  `2025-11-25`, and `2026-07-28`, and `server/discover` lists them. It answers
  `initialize` with the requested version when it is one of the first four, and
  with `2024-11-05` otherwise. `2026-07-28` has no `initialize`: each request
  carries its version and client capabilities in `_meta`. Declared
  capabilities: `tools` and `resources`.
- Server identity at `initialize`: name `stellar-agent-mcp`, version matching
  the workspace package version, `0.2.0-alpha.2`.
- The server refuses to start if the active profile sets `mcp_disabled = true`,
  exiting 1 with `mcp.disabled_per_profile`.
- The operator can halt a running server's profile with
  `stellar-agent profile halt <name>`. The server reads the halt marker at the
  start of non-read-only calls after applicable build refusal. While it exists, a tool that is not read-only
  refuses with `profile.halted` before any call-time keyring access, policy evaluation,
  store reload, or network request; the halt takes effect on the next call.
  An unresolved data root returns the business code `profile.halt_unreadable`
  at admission, before approval-directory resolution.
  The refused set includes the simulate steps (`stellar_pay`,
  `stellar_create_account`, `stellar_trustline`, `stellar_claim`,
  `stellar_rule_create`), `stellar_mpp_charge_prepare`,
  `stellar_mpp_record_receipt`, `stellar_mpp_reconcile_transaction`,
  `stellar_transaction_status`, `stellar_friendbot`, and
  `stellar_sep24_interactive_url`. `stellar_toolset_invoke` refuses every
  action whose routed tool is not read-only, including `stellar_pay`, and
  answers a read-only one. The read-only tools (`stellar_balances`,
  `stellar_fee_stats`, `stellar_dex_quote`, `stellar_signed_intents_list`, `stellar_rules_list`,
  `stellar_rules_get`, `stellar_sep43_get_address`, `stellar_sep43_get_network`,
  `stellar_sep47_discover`, `stellar_sep48_preview_invocation`,
  `stellar_sep53_verify_message`, `stellar_sep6_deposit_info`,
  `stellar_sep7_parse_uri`, `stellar_x402_parse_receipt`,
  `stellar_mpp_authorization_status`, `stellar_approval_status`,
  `stellar_toolset_list`) and the resources
  keep answering. An unreadable marker refuses with `profile.halt_unreadable`.
  Neither code is retryable by the agent: stop and report the message to the
  operator, who lifts the halt with `stellar-agent profile resume <name>`.
- On protected testnet, report `profile.protected_writes_unavailable` to the
  operator. Read-only tools and resources keep answering.
- Mainnet builds without `mainnet-write` refuse the four classic prepare/commit
  pairs, both x402 payment tools, and both toolset payment actions before halt.
  The code is `network.mainnet_write_forbidden`; the message is
  `this mainnet write is structurally refused`. Other toolset actions retain halt precedence.
  Direct payments and claims check protected admission before parsing transaction arguments.
- Process startup loads and reconciles the profile, checks `mcp_disabled` and
  key scope, then initializes the backend before policy construction.
  Selected Noop tolerates an unavailable owner namespace whenever unselected Noop does.
  V1 still requires namespace derivation and verification. Halted profiles can start for inspection.
- The server refuses to start when a named profile has no profile file (it is
  never replaced by the first-run testnet fallback), when the profile name is
  not a safe path component, or when the profile file's keyring coordinates name
  a different profile than the one selected, the state a profile file copied
  from another profile is in.
- A mainnet profile or a protected testnet profile that `STELLAR_AGENT_PROFILE`
  or the name `default` selects exits with
  `profile.protected_requires_explicit_profile`. The message names the selection
  source and `stellar-agent-mcp --profile NAME`, and leaves out the requested
  name, which may be a value typed into the wrong place.

At startup, an invalid V1 owner signature prompts policy review and re-signing, while a policy body error, such as an unknown key, gets no signing hint.

A generic client stanza points the spawn command at the binary:

```json
{
  "mcpServers": {
    "stellar-agent": {
      "command": "/absolute/path/to/stellar-agent-mcp",
      "args": ["--profile", "alice"]
    }
  }
}
```

Omit the `args` entries to serve the `default` profile.

## Manual JSON-RPC requests

Send newline-delimited JSON-RPC messages to the server's stdio input. MCP clients
usually initialize the connection automatically. For a manual session, send
`initialize` first, then the `notifications/initialized` notification. Replace
each placeholder with a value from the selected profile or an earlier response.
Use a funded testnet account for payment calls. The selected profile needs
populated signer, nonce-key and audit chain key entries in the keyring, and the
signer must match the payment source. Amounts are strings with a unit:
`"10 XLM"` for native, or the exact, case-sensitive asset code for an issued
asset, such as `"10.5 USDC"` with `USDC:<issuer>`.

Initialize the connection:

```json
{"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2024-11-05", "capabilities": {}, "clientInfo": {"name": "manual-client", "version": "1.0.0"}}}
```

After the initialize response, send this notification:

```json
{"jsonrpc": "2.0", "method": "notifications/initialized"}
```

A session starts with `initialize`. Before it, the server answers `ping` and
`server/discover`, and drops notifications. Another request without a complete
`_meta` gets a `-32602` error, and one with a version the server does not offer
gets a `-32022` error. A line that is not a JSON-RPC message, or one over the
line limit, gets its `-32700` answer. A line that is not a JSON-RPC message and
holds a `method` the server does not know and no `id` is skipped without an
answer. The server keeps waiting after each of them.

A request with a complete `_meta` and an offered version is served without
`initialize`; each later request except `initialize` then needs its `_meta` too.
A JSON-RPC response or error as the first message ends the session without a
stdout answer, and the server exits 1. Restart the server and start again.

List the tools and the resources, and read one resource by a URI from the list:

```json
{"jsonrpc": "2.0", "id": 7, "method": "tools/list"}
{"jsonrpc": "2.0", "id": 8, "method": "resources/list"}
{"jsonrpc": "2.0", "id": 9, "method": "resources/read", "params": {"uri": "mcp-resource://profiles/<name>"}}
```

Then send these five tool requests, one per line and one at a time:

```json
{"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "stellar_balances", "arguments": {"chain_id": "stellar:testnet", "account_id": "<G-strkey-account>"}}}
{"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "stellar_friendbot", "arguments": {"chain_id": "stellar:testnet", "account_id": "<testnet-account-to-fund>"}}}
{"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {"name": "stellar_pay", "arguments": {"chain_id": "stellar:testnet", "source": "<funded-source-G-strkey>", "destination": "<destination-G-strkey>", "amount": "10 XLM", "asset": "native"}}}
{"jsonrpc": "2.0", "id": 5, "method": "tools/call", "params": {"name": "stellar_pay_commit", "arguments": {"chain_id": "stellar:testnet", "source": "<same-source>", "destination": "<same-destination>", "amount": "10 XLM", "asset": "native", "nonce": "<nonce-from-stellar_pay>", "expires_at_unix_ms": 1893456000000, "envelope_xdr": "<envelope_xdr-from-stellar_pay>"}}}
{"jsonrpc": "2.0", "id": 6, "method": "tools/call", "params": {"name": "stellar_transaction_status", "arguments": {"chain_id": "stellar:testnet", "tx_hash": "<64-lowercase-hex-transaction-hash>"}}}
```

The commit request needs values from the simulation response, and the status
request needs the transaction hash from the commit response. Use the same
payment arguments in `stellar_pay` and `stellar_pay_commit`. Copy
`nonce`, `expires_at_unix_ms`, and `envelope_xdr` unchanged from the simulation
response; replace the example expiry with its returned integer. The commit call
signs and submits the payment. When policy requires operator approval, the
simulation response carries `approval_nonce` in its `approval` object. The
operator runs `stellar-agent approve --id <approval_nonce> --profile <name>` as
the same local user as the server. The commit request then carries that nonce.

On a protected profile, `stellar_pay_commit`, `stellar_create_account_commit`,
`stellar_trustline_commit` and `stellar_claim_commit` rebuild the envelope
from the intent their preparation stored under the business id, at the fee
per operation of the prepared envelope. They need no `nonce`,
`expires_at_unix_ms` or `envelope_xdr`, so a commit after a server restart
still proceeds. Their other arguments must match the preparation's, or the
commit refuses with `operation.business_id_conflict`. A payment through a
toolset keeps the three fields and the nonce check.

## The result envelope

Every tool returns the same JSON envelope, with five success-path exceptions:

```json
{ "ok": true, "data": { }, "request_id": "..." }
```

`stellar_toolset_list` returns a bare JSON array. `stellar_dex_trade`,
`stellar_dex_quote`, `stellar_defindex_vault_deposit`, and
`stellar_defindex_vault_withdraw` return a bare object carrying a `status`
field on success; their business errors use the envelope.
`stellar_dex_trade`, `stellar_defindex_vault_deposit`, `stellar_defindex_vault_withdraw`, `stellar_x402_create_payment`, and `stellar_x402_authenticated_payment` preserve signer and keyring failures with their original `auth.*` codes and messages.

Arguments that do not match the tool's input schema return a tool result with
`isError: true`. For a missing field or a field of the wrong type, the text is
`<tool>: the arguments have a missing field or a field of the wrong type or value`.
An unknown argument name refuses before that check, with the text
`<tool>: unknown field "<name>"; allowed fields: <names>` or
`<tool>: unknown field "<name>"; takes no fields`. In the `args` of a toolset
call it refuses the same way, and `<tool>` is the routed tool.
An unknown field inside an entry of `stellar_balances.assets` answers with the
text for a wrong field.
Some refusals use the JSON-RPC error channel instead of the envelope.
Arguments that match the schema but fail a value check, and a `chain_id`
mismatch, return JSON-RPC error -32602. The toolset capability refusals are
JSON-RPC errors too.
`toolset.first_invoke_approval_required` is a JSON-RPC error too, and its error
data carries the `approval_nonce`.

On failure, `ok` is `false` and `error` carries a stable wire `code` (such as
`policy.deny.<reason>`, `policy.approval_required`, or `profile.halted`) instead
of `data`. Branch on
`ok`; use `code` for control flow, not the human message. The `request_id`
correlates the call with the audit log. Raw argument values are never written to
the audit log; only key names and lifecycle metadata are recorded. Typed value events retain each leg's amount, asset, and redacted destination.

Three codes carry an `error.details` object as well: `submission.tx_timeout`,
`submission.tx_already_submitted` and `submission.hash_mismatch`. Each reports a
submission whose outcome the wallet cannot settle on its own; `details` carries
the full transaction hash the message redacts. No other code carries `details`.
See "Unresolved submissions" below.

The four classic MCP commits obtain a witness after their policy and fee checks
and before the audit pre-flight. They then find the submission record, check the
signer, consume the nonce, read the enrollment again and sign. On a protected
profile the endpoint's readiness, the enrollment, the receipts and the spending
window come before the nonce, and the key loads at the signature. On standard
testnet the key loads before the nonce.

Canonical direct and toolset commits obtain one witness over the final rebuilt
envelope after policy, fee and deadline selection, before the audit pre-flight. A toolset continuation authenticates its original
preparation proof; a direct canonical commit needs no nonce.
Results include `cross_check`; the pending row carries a passed witness.
Trustline and claim commits are unvalued. Standard testnet without an oracle reports
`skipped`; a configured but unavailable oracle refuses `network.witness_unavailable`.
Disagreements refuse `simulation.divergence`. Credential failures keep
`network.rpc_credential_refused` or the keyring code of the oracle credential
read (`auth.keyring_*`). A refusal before nonce consumption leaves the nonce
usable. A later refusal, such as one of the resolver or of the second enrollment
read, leaves it spent.
The nonce expiry is checked against a clock read after the audit pre-flight and the
signer check, before the wait for the replay window. A nonce that expires while the
oracle answers refuses `nonce.expired`.

### Cross-check status and reason

The `cross_check` result carries a `status` and an optional `reason`. Only a passed
comparison supplies an oracle witness.

| Status | Reason | Meaning |
| --- | --- | --- |
| `skipped` | `oracle_not_configured` | A required comparison can be skipped on standard testnet when no oracle is configured. No oracle comparison takes place. No oracle witness is supplied. |
| `not_required` | `below_threshold` | The amount is below its effective threshold and no memo observation or unvalued operation independently requires a comparison. No oracle witness is supplied; amount thresholds do not override memo or unvalued requirements. |

`stellar_trustline_commit` reads the issuer again and verifies the stored
clawback opt-in for that trustline. An absent issuer refuses `trustline.gate_refused`.
A removal (limit 0) needs neither an existing issuer nor an opt-in.
Both tools read the issuer under the same deadline as the holder. A timeout
returns `network.endpoint_not_ready`. Other issuer read errors keep their own codes and scrubbed messages.
Clawback without a current, verified opt-in refuses
`trustline.clawback_opt_in_required`, including when the issuer enables clawback
after prepare. Nothing is signed and no new approval is minted.
Re-invoke `stellar_trustline` to obtain a new opt-in request.
A verified opt-in permits the commit to continue to its witness.

`stellar_claim_commit` witnesses the source account and complete fresh
claimable-balance record and the current issued-asset trustline.
An issuer that claims its own asset needs no trustline, and none is read.
Both canonical and legacy commits check trustline existence, authorization and
headroom before signing and before legacy nonce consumption.

Canonical claim preparation witnesses the complete record before storing or
offering approval. Repeated preparation witnesses a fresh candidate and retains
the original approval challenge. Every rebuild and final signing check compares
the stored intent with the witnessed facts.
Different facts refuse with `simulation.divergence`, preserving the original
operation and approval. Use a new business ID for changed facts.
The envelope identifies the balance; its asset and amount come from the ledger
entry. Standalone `approve --id` and inbox consent show stored ledger-entry facts
without a witness read. The wallet checks them against the second endpoint before
signing. A witness does not guarantee eventual ledger execution.

Wrong response keys, internal IDs, entry kinds, malformed XDR and extra entries
refuse with `protocol.xdr_codec_failed` on ordinary claim reads.
Asset codes require nonempty ASCII alphanumeric text with trailing zero padding:
1-4 characters in four bytes or 5-12 in twelve bytes.
This check precedes trustline lookup and witnessing.
Ordinary testnet keeps skipped comparisons; legacy preparation obtains no witness.

## Gating model in brief

Every call except three MPP tools, `stellar_x402_parse_receipt`, and `stellar_dex_quote` passes through one
gate before the tool signs or submits. Preparation and the reads the decision needs, such as the endpoint
identity check and the account read, can run first.
`stellar_mpp_record_receipt`, `stellar_mpp_reconcile_transaction`, and
`stellar_mpp_authorization_status` check the profile and read the MPP store
without a policy verdict.
`stellar_x402_parse_receipt` decodes caller-supplied text offline, with no policy verdict and no profile, keyring, or network access.
`stellar_dex_quote` passes no gate. It reads through the profile's RPC endpoint.
The policy engine returns one verdict:

- `Allow`: the tool proceeds.
- `Deny`: refused with wire code `policy.deny.<reason>` or the balance floor's `account.*` code.
- `RequireApproval`: an out-of-band operator approval is required.

### Classic mainnet authorization

Builds with default features carry `mainnet-write`; a `--no-default-features`
build omits it. The MCP server in these builds admits `stellar_pay_commit`,
`stellar_claim_commit`, `stellar_create_account_commit`, and
`stellar_trustline_commit` after setup.
Both prepare and commit policy names need matching rules. Under Allow, a
protected commit signs without an approval. Under RequireApproval, it needs a
verified approval. On a protected profile a commit evaluates both its own name and its
preparation's name, and the stricter decision governs.
For a direct standard testnet commit, its own rule decides, so a commit rule needs its own
`decision = "require_approval"` to require an approval.
On a protected profile a pending approval uses the shorter lifetime from the two evaluations. Allow
contributes 600 seconds; RequireApproval supplies its configured lifetime.
Authorization defaults to 120 seconds and cannot outlive the governing
decision.

On an admitted protected server, an x402 payment under Allow returns the payment
in one call. Under RequireApproval it takes two calls. [x402](#x402) describes
both.

Paired preparation refuses an undecodable envelope with `simulation.divergence`.
On either testnet profile and on mainnet with `mainnet-write`, every classic prepare
and commit (both supplied-envelope and canonical routes) enforces the shared
operational readiness check (`getHealth` healthy and latest ledger closed within
60 seconds of the host clock; `network.endpoint_not_ready` on endpoint failure,
`wallet.clock_error` on clock failure). Commits probe primary identity before
operation lookup, run entry readiness and source sequence catch-up on one shared
30-second entry deadline after lookup (so retained replays need no readiness).
Protected commits also run a late readiness check before signing, with post-mint oracle observation
bounded to the earlier of two seconds and half remaining authority. A matched `balance_floor` also adds an observed
operating account read with retained reservations to the preparation and commit
of `stellar_pay`, `stellar_claim`, `stellar_trustline`, and
`stellar_create_account`.
On standard testnet, each direct commit selects floors from its own rule. A floor only on
the preparation rule adds no floor readiness, account, or history read to the commit.
Toolset payment preparation and commit also select the outer invocation rule
and forward one observed floor source to their evaluations. On standard testnet, the
early outer gate defers the floor and reserve, and the routed preparation and
envelope commit evaluate the same outer rule strictly against that source.
Mainnet resolution enforces the greater routed and outer first-rule floor under the mint lock.
On a protected profile, commits consider both rules and refuse `account.unread` when the
commit rule's floor is missing or below the preparation rule's floor.
A denied rule retains its wire code, `policy.deny.*` or a balance floor's
`account.*`; an unknown decision uses
`policy.unexpected_decision`. None of these refusals persists an approval.
On a protected profile, each commit evaluates both names before attestation validation. A
proof supplied there under Allow to a classic commit or an x402 payment tool verifies
against its approval's durable record and is spent like a required one. A proof
without a durable record refuses and stays unspent. On standard testnet, classic commits
for payments, claims, account creation and trustlines check the origin of any
approval nonce you supply. They refuse a nonce from a protected approval or one
whose history they cannot read, even under `Allow`. Under `Allow`, these commits
ignore ordinary proofs. On standard testnet, x402 and SEP-43 tools ignore any
proof under `Allow` and leave the approval unspent.
`stellar_rule_create_commit` always
requires approval, so it verifies and spends its approval under Allow too.
`stellar_mpp_charge_commit` takes no approval arguments.

Classic envelope rebuilds select deadline checks from effective protection in
both builds. Protected checks preserve the presented zero-minimum Time bounds
and require more than 30 seconds remaining and at most 120 seconds ahead.
They decode shape before reading the clock; clock failures retain
`wallet.clock_error`. Protected commits persist each attempt's fixed `send_by_ms`
(`maxTime - 30s`, capped by authority expiry and unchanged across restart) and
refuse sends at or past `send_by_ms`. Standard rebuilds retain absent
preconditions, so supplied Time or V2 preconditions diverge without a
bounds-clock read.
The protocol nonce still binds the original bytes, expiry, tool, and actual chain.

Classic previews on protected profiles carry an on-chain deadline 120 seconds after they are
built, or for `stellar_pay` the last whole second before its decision's end
when that comes first, bound into consent and the protocol nonce. A commit of
an exact-envelope record copies this deadline into its rebuild.
Canonical commits, including toolset payments, set a fresh deadline bounded by
authority, retained execution and any grant expiry. Toolset commits retain the
original invocation proof and its 120-second nonce lifetime. A protected envelope commit whose envelope carries no valid deadline refuses
with `simulation.deadline_invalid`; simulate again for a fresh envelope.

| Classic commit code | Meaning |
|---|---|
| `simulation.divergence` | An envelope-only rebuild differs from presented bytes, or canonical intent matching fails after the preceding restriction, source and fee checks pass. |
| `simulation.deadline_invalid` | The protected envelope rebuild requires a valid on-chain deadline. Simulate again for a fresh envelope. |
| `nonce.expired` | Nonce expiry, HMAC mismatch, or classic commit builder failure. Claim preparation keeps its protocol-error contract. |

Both builds verify protected policies and installation records.
For an enabled protected testnet profile, both builds also check the stored
network settings and verify the enrolled signer at startup.
On mainnet, only builds with `mainnet-write` perform these extra checks.
If a required check fails, the server does not start.

On mainnet, the server returns `network.mainnet_write_forbidden` for unsupported
writes. On a protected profile, it returns `network.protected_write_refused` for
missing requirements. These include the V1 engine, verified policy,
enablement, checked profile and profiles directory. A stored
or merged `oracle_provider_url` that is absent or names another host than the
signed `oracle_host` fails enablement, so startup aborts with
`profile.protections_enablement_invalid` naming `on_disk_oracle_host` or
`merged_oracle_host`. Admission also refuses a context profile without
`oracle_provider_url` with `profile.protected_oracle_required`, before signing.
The server uses the endpoints it loaded at startup.
Before a protected commit or settlement, it checks the policy and enablement again.
Changing the stored RPC or oracle host makes that check fail with
`network.protected_write_refused`.
Without the required startup evidence, the server skips protected settlement.
A wallet-owned mainnet or protected testnet transaction stays `UNKNOWN` without a
checked decision. An ordinary testnet transaction, recorded or not, and an
unrecorded hash use the primary status answer.

After `profile enable-mainnet` or `profile sign-policy`, restart the MCP server.
Startup refuses a protected policy whose `[protections]` or `[mainnet]` table lists no approval
credentials, read-only use included, with `policy.protected_minimum_unmet` and
`requirement=approval_credentials`. On mainnet, a signed policy without either
table needs no approval credentials to start, and serves no mainnet write; see
[Approval credentials](profiles-and-keys.md#approval-credentials).
Freshness compares current policy and enablement facts without advancing the pin.
Admission and freshness recheck build and halt before verification reads.
Settlement and current-policy queries retain their missing-evidence fallbacks.
On protected profiles, direct payments, toolset payments, claims and trustline changes check freshness before parsing transaction arguments, including during preparation.
Mainnet classic commits check the chain before lookup or endpoint requests, even if the business id is missing or invalid.
Mainnet classic commits verify signer enrollment before spending a protocol nonce.
Empty memo text counts as absent for the destination memo check.
A compacted canonical trustline change requires the original envelope to compare
the holder, asset, limit and fee bound with the retained digest. A missing envelope
or a mismatch returns `operation.business_id_conflict`. Check `stellar_transaction_status`
before using another id.
A compacted payment retains a digest of its terms.
The original envelope can supply an explicit fee. A changed policy or fee cap can prevent a match even with the envelope.
A compacted payment that cannot be matched returns `operation.business_id_conflict` and may already have paid.
Check `stellar_transaction_status` with that `business_id` before using a new one.
On a protected profile both x402 entries check freshness before opening an operation and keep
their later approval and authority checkpoints.
A changed binding reports `network.protected_write_refused` with
`enablement or policy changed, restart the server`. Missing startup authority
instead names the missing prerequisite.

Missing, invalid, expired, or unverifiable approvals use
`policy.approval_required`. On a protected profile that includes every approval without a
verified presence receipt: a version 4 approval, an assertion that does not
verify or comes from a credential the signed policy does not list, and a
receipt bound to a policy other than the current one. Protected consent
requires a verified passkey assertion from an approval credential in the
owner-signed policy, and the operator approves on the local passkey page or at
the signed approval origin. Never
try to produce an approval yourself; report the refusal to the operator. A
live rejection uses `policy.approval_rejected`. An approval
held by a submission receipt uses `policy.approval_consumed`. On standard
testnet a live consumed approval or a protected consumption marker also uses
that code, including after collection or restoration.
The protected time floor refuses a restored payload whose expiry has lapsed with `policy.approval_required`.
It also refuses an approval that was never spent when its expiry lies at or below the floor, for example after the clock moves back. Profiles that share an attestation key share the floor.
Standard testnet x402, SEP-43 sign-only and rule approvals consult the spent record's markers.
Standard testnet x402 and SEP-43 sign-only approvals check a nonce's own marker after proof-field decoding and the receipt check, before the pending file is read.
A direct rule commit checks its marker after the policy gate and before it opens the pending file. It decodes the proof fields after the payload checks and has no receipt check.
It reads the attestation key after these checks, with both snapshot locks released.
Toolset invoke checks the rule approval's protected nonce marker before opening pending. For direct rule commits, x402 and SEP-43 sign-only approvals, payload expiry, including the protected floor, precedes rejection when no matching marker exists.
Toolset invoke checks only the protected floor before matching the entry kind.
Without a matching marker, a rejected entry above that floor returns JSON-RPC error `-32602` with `toolset.gated_missing_approval_nonce`, even if expired.
Standard testnet payment, account-creation and trustline commits, including SEP-43 sign-and-submit, read only the floor, after the rejection, consumption and subject checks. An unreadable or malformed record refuses them with `policy.approval_required`.
Receipt-backed classic commits and SEP-43 sign-and-submit use receipts.
Classic MCP commits decode arguments, check addresses, probe the endpoint and apply policy before checking consumption.
On standard testnet under `Allow`, classic commits ignore ordinary proofs.
They refuse a nonce from a protected approval or one whose history they cannot read.
Under the same policy, x402 and SEP-43 tools ignore any proof without spending it.
Expired tombstones without that evidence use `policy.approval_required`.
On a protected profile a repeated proof of a completed payment
answers `policy.approval_required`; only a submission receipt or a proof of
another operation answers `policy.approval_consumed`.
On a protected profile a commit verifies the consent of the wallet's durable
approval record, never of the approval inbox. The inbox is read
only to report a live rejection, as `policy.approval_rejected`, while the approval
still waits for consent or when no durable record of it exists. There a
revoked approval returns `approval.revoked`, and a verified approval whose
queued consent row has no exact Delivered evidence returns
`approval.consent_undelivered`. On standard testnet, an entry whose stored payment
destination is not a canonical G or M address (classic payment) or C address
(contract payment), or whose payment recovery binding is inconsistent, returns
`approval.entry_inconsistent`.
`stellar_approval_status` takes `approval_id` and reports one approval's
retained state. It consumes nothing and grants no signing authority.
If recording fails after authorization consumption, the wallet keeps the
receipt and reports an unknown outcome. The same `business_id` returns the
stored outcome. Reusing the approval under another `business_id` returns
`policy.approval_consumed`. Check the receipt before retrying.

The wallet's own signing paths sign mainnet payloads only under mainnet
authorization. The library signers enforce it too: every `Signer`, the public
keyring handle included, signs a mainnet transaction or Soroban authorization
payload only under a mainnet authorization. Code running as the same OS user
with access to a keyring entry can read its seed directly. The keyring entry
is the custody boundary.
Ordinary submission refuses the declared mainnet passphrase or known mainnet
host before RPC. Authorized entry points check sealed authority independently.
Durable consumption precedes sending.
Classic MCP authorization refusal renders
`the protected write was refused before submission; nothing was sent`.
Classic MCP uses this message at both signing and submission boundaries.
A signer may run before its result is rejected. An envelope may already carry
a signature.

Report authorization refusal to the operator. Fresh preparation and fresh
approval are required for a retry; do not switch networks. The operator reads
`path` and `precondition` in the warn-level `protected authorization refused` log.
A submission timeout has an unknown outcome and requires transaction
reconciliation.

Public SEP-43 signing, generic SEP-53 signing, DeFi, and rule writes are
excluded on mainnet. On mainnet, `stellar_toolset_invoke` admits only its exact
`stellar_pay` and `stellar_pay_commit` actions; every other toolset action
refuses. Wallet guards use `network.mainnet_write_forbidden`.
The guard covers all four MPP writes, which also refuse protected testnet with
`profile.protected_writes_unavailable`. Only `stellar_mpp_authorization_status`
uses `mpp.network_forbidden` on mainnet. On every protected profile, Noop allows
non-destructive tools and refuses destructive ones with `policy.engine_required`.

In builds without `mainnet-write`, the four classic preparations refuse a mainnet
profile at entry with `network.mainnet_write_forbidden`, before any endpoint request.
On testnet and in builds with `mainnet-write`, they probe endpoint identity before
action reads. Commits probe after admission and before consuming the envelope
nonce. On protected profiles, commits require a signed classic fee cap even when
the profile sets one, using the smaller value when both exist. Protected profiles require a verified policy
before preparation builds an envelope. Standard testnet uses the stored cap
if present. A higher profile value warns.
The enabled-policy minimum requires the signed field. The resolver independently
evaluates effective fees and thresholds for the bound action.
See [fee precedence](profiles-and-keys.md#thresholds-and-fees).

Trustline envelope commits check the fee cap after policy and attestation,
before rebuilding the envelope and checking the issuer.
Standard profiles also check the cap before reading the source account.
Pay, create-account and claim check the envelope fee before rebuilding.
Claim checks the cap after policy, claimant, predicate and trustline checks.

How `RequireApproval` is satisfied depends on tool shape:

- Two-phase signing verbs (`stellar_pay`, `stellar_create_account`,
  `stellar_trustline`, `stellar_claim`, each paired with a `*_commit`) split
  into a simulate step and a commit step. The simulate step builds an envelope
  and mints a single-use nonce. It records a pending approval when policy
  requires approval for the simulate tool or its paired commit tool. On a protected
  profile it also opens a durable approval record linked to the operation of its
  `business_id`. The envelope commit verifies the attestation, byte-compares the
  envelope against a fresh rebuild, then verifies the protocol nonce. On standard testnet it verifies the HMAC-SHA256
  attestation. On a protected profile it verifies the approval witness against the current
  signed policy. It then signs from the keyring and submits. It re-evaluates its own tool name against current state
  and can still deny. An exhausted cap returns
  `policy.deny.per_period_cap_exceeded`. The loaded policy document stays fixed
  for the server's lifetime. Missing, invalid, or expired approval uses
  `policy.approval_required`. A live rejection uses `policy.approval_rejected`.
  An approval held by a submission receipt, or on standard testnet a live
  consumed approval, uses `policy.approval_consumed`. On a protected profile a repeated proof of a
  completed payment answers `policy.approval_required`; only a submission
  receipt or a proof of another operation answers `policy.approval_consumed`.
- `stellar_mpp_charge_prepare` stops on a denial or policy error. Otherwise
  it records a pending approval if its own rule or the rule for
  `stellar_mpp_charge_commit` requires one. The request keeps its
  challenge-bounded lifetime.
- `stellar_rule_create` records its pending rule proposal unconditionally.
- One-shot signing verbs sign in a single call. If the policy returns
  `RequireApproval` for one of these, the call is refused fail-closed with
  `policy.approval_required_unsupported`; the wallet never signs without a
  verified approval. The SEP-43 transaction tools approve a single payment,
  path payment, account creation or trustline change in two calls.

Separately from the policy verdict, every commit/submit tool that signs or
moves value proves the active profile's audit chain-root key is acquirable
BEFORE the signer is loaded or anything is submitted, refusing
`audit.chain_key_unavailable` otherwise (see
[Approvals and audit](approvals-and-audit.md#fail-closed-on-an-unminted-audit-key)).
`stellar_mpp_charge_commit` runs the same acquisition after it reads its
approval and before it loads the signing key. Each acquisition also drains
the rows `stellar-agent approve`, `profile halt`, and `profile resume` queued
while the server held the audit writer, so they are in the log before the key
loads, unless the drain defers the batch; a protected consumption then refuses.
The SEP-43 and SEP-53 sign-only tools (`stellar_sep43_sign_transaction`,
`stellar_sep43_sign_auth_entry`, `stellar_sep43_sign_message`, and
`stellar_sep53_sign_message`) run the same pre-flight. Each records an
`opaque_payload_signed` audit row when the signature is produced (redacted
payload digest and redacted signer; the caller broadcasts externally, so the
row records signature production, not confirmation). A transaction or
auth-entry row also carries the allowed payment legs with amount, asset, and
redacted destination.

## chain_id requirement

`chain_id` carries the CAIP-2 chain id (`stellar:testnet` or `stellar:mainnet`)
and must match the loaded profile. The x402 requirement `network` spells mainnet
`stellar:pubnet`; that spelling is not a valid `chain_id`.

- Required by every tool EXCEPT: `stellar_x402_parse_receipt`,
  `stellar_toolset_list`, `stellar_toolset_invoke`,
  `stellar_signed_intents_list`, `stellar_approval_status`, and the five
  `stellar_mpp_*` tools.
- `stellar_signed_intents_list` and `stellar_approval_status` reject a
  `chain_id` field as unknown.
- The five MPP tools reject a `chain_id` field as unknown and act on the chain
  of the server's profile.
- `stellar_toolset_invoke` accepts an optional `chain_id` that it forwards to the
  routed tool, which may itself require it.
- For `stellar_sep43_get_address` and `stellar_sep43_get_network`, `chain_id` is
  optional and defaults to the profile chain when omitted, but is still validated
  against the profile when supplied.

A mismatch is refused before policy evaluation. On testnet and in builds with
`mainnet-write`, classic simulate tools check the endpoint and read accounts
before checking `chain_id`. An endpoint refusal takes precedence there.
On mainnet classic commits check `chain_id` before the endpoint probe. The x402 payment tools
validate their payment requirements first, so invalid requirements answer
their own `x402.*` code before the `chain_id` check.

In builds without `mainnet-write`, the four classic prepares refuse a mainnet
profile at entry with `network.mainnet_write_forbidden`, before endpoint
requests, key access, or state writes.

## Amount and asset conventions

- Dual-unit amount fields (`amount`, `starting_balance`) are decimal strings with
  an explicit unit suffix, never JSON numbers. Starting balances use `XLM`.
- Asset descriptors: `"native"` or `"XLM"` (case-insensitive) for XLM, or
  `"CODE:GISSUER"` for non-native assets.
- Every value-denominated field is a decimal string, never a JSON number, on
  BOTH inputs and outputs. This includes raw stroop/base-unit fields with no
  unit label (`amount_in_stroops`, `amount_stroops`, `starting_balance_stroops`,
  `limit_stroops`, fee fields, fee-stats percentiles) as well as the i128
  on-chain quantities (`qty_in` / `qty_out_min` / `qty`, `amounts_desired` /
  `amounts_min` / `min_amounts_out`, `withdraw_shares`). A JSON number backed
  by `f64` cannot represent an integer exactly once it exceeds `2^53`, so a
  raw JSON number is rejected on every input of this class: the field is
  String-typed and the schema itself refuses a number. Anchor-facing amounts
  (`deposit_hint`) are plain decimal strings without XLM-stroop semantics.
  The one documented exception is the SEP-6 passthrough fields
  (`sep6_deposit_info`'s `fee_fixed` / `fee_percent` / `min_amount` /
  `max_amount`): these relay a third-party anchor's own SEP-6 payload
  verbatim and stay whatever type the anchor sent.
- Classic fee selector (`fee` field): `<stroops>` from 100, `auto`, or `auto:pNN`.

## Payments and accounts

| Tool | Purpose | Gating |
| --- | --- | --- |
| `stellar_pay` | Build a payment envelope, run the SEP-29 memo-required check for a G address, mint a single-use nonce. The source needs spendable XLM for the fee and for an XLM amount. An issued asset needs a trustline that covers the amount. The issuer of the asset needs no trustline. | No signing; no submission. Mints the nonce the commit step consumes. An approval block includes `profile` and `chain_id`. Mainnet checks admission and freshness first. A C destination is paid through the asset's contract, and `fee` is then the inclusion bid under the total contract transfer cap. A memo with a C address refuses with `validation.contract_payment_memo_unsupported`, and a W address with `validation.contract_payment_unavailable`, before any request, approval or nonce. |
| `stellar_pay_commit` | Re-check the envelope, verify the nonce, sign from the keyring, submit. | Signs and submits. Two-phase; approval spine. On mainnet admission and freshness precede asset and amount parsing. The destination codes match `stellar_pay`. An envelope with any contract call other than the verified transfer to the C destination refuses with `validation.contract_payment_invalid`, or with `validation.contract_payment_memo_unsupported` when it carries a memo. Both refuse before any request or nonce use. |
| `stellar_create_account` | Build the CreateAccount envelope, mint a single-use nonce. | No signing; no submission. Mints the nonce the commit step consumes. An approval block includes `profile` and `chain_id`. |
| `stellar_create_account_commit` | Re-check the envelope, verify the nonce, sign, submit. | Signs and submits. Two-phase; approval spine. |
| `stellar_balances` | Fetch native XLM balance and optional trustline balances. | Read-only. |
| `stellar_friendbot` | Fund a testnet account via Friendbot. | Mutating, testnet-only; gated. |
| `stellar_transaction_status` | Check one submitted transaction against the chain. On standard testnet the server records a reported success for an ordinary transaction using its receipt or reservation. Returns `record` (with `release_code`, `settlement_evidence: "unavailable"` and an optional `settlement_decision_id`) and `reservation`. `record` is display data and authenticates no settlement. On a mainnet profile an authenticated classic attempt reports cached recovery evidence or `UNKNOWN` and sends no additional transaction lookup. Every wallet-owned mainnet or protected testnet transaction without a checked decision reports `UNKNOWN`, including orphan receipts and claims without receipts. On mainnet only an unrecorded hash uses the primary status lookup. Protected testnet settlement and paired recovery require a currently protected profile and fresh write evidence. The legacy reconciliation pass keeps unexpired mainnet reservations pending without a chain request. On mainnet it reconciles only with the startup mainnet write context, verified policy, enablement record, and explicit profiles directory. The operation also requires build support and successful halt and freshness checks. Without the startup prerequisites it uses checked stored evidence, or `UNKNOWN` for a wallet-owned mainnet subject; only an unrecorded hash uses the primary lookup. | Reads the chain, writes the wallet's record; moves no value and never sends. The way out of `submission.tx_timeout`. |

`stellar_transaction_status` refuses with `submission.record_unavailable` when the spending-window file cannot be read.

### Business ids

On a protected profile every value tool requires `business_id`: the four classic
prepare tools, their commits, and both x402 payment tools. The id names one
value operation and has 1 to 64 printable ASCII characters without a space.
A missing id returns `validation.business_id_required` and a malformed one
`validation.business_id_invalid`. A matching retry under a retained id answers with the
stored operation and does no new work. Its `data` holds `status: "replayed"`,
`business_id`, `operation` (`id`, `state`, `tx_hash`, `ledger`, `error_code`)
and `next` (`none`, `wait`, `approve` or `retry`). An eligible waiting record
returns its stored envelope. On a retry, the four classic preparation tools check the stored fee against
the current cap and use that fee for policy and balance checks. Except for a
payment to a C address, a fresh bid is still selected, which can fail. It
supplies the selection label of every tool but `stellar_claim`.
If the stored fee exceeds the cap, let the record's window end, then prepare
under a new `business_id` with a fee within the cap.
A preparation retried before its retained approval interval starts leaves the inbox unchanged.
`stellar_create_account`, `stellar_claim`, `stellar_trustline`, and both x402 tools return `approval.expired`.
`stellar_pay` returns `policy.approval_required`.
If its linked approval is gone, it returns
`approval.not_found` and asks to prepare again under a new `business_id`.
Another intent under the same id returns
`operation.business_id_conflict`, and so does a commit of an envelope the id's
record does not bind. For older envelope records, a payment, account creation, claim or
trustline commit with changed arguments and the original envelope returns
`simulation.divergence` instead of replaying the operation.
For resumed canonical toolset payments, a matching live consumed preparation first refuses with `nonce.replayed`.
A commit under another id than its preparation's
returns `operation.business_id_mismatch`. A sent attempt reads
`sent_outcome_unknown` until checked recovery settles it. An eligible operator
receipt clear can instead cancel a classic unknown operation; see
[receipt clear](cli-reference.md#tx-receipt-clear-envelope_hash---acknowledge-flags).
Every success result
of a call with an id carries it in `data.business_id`. On standard testnet a supplied
id is validated and echoed, and no record exists.

### stellar_pay (simulate) arguments

| Field | Type | Required | Notes |
| --- | --- | --- | --- |
| `chain_id` | string | yes | CAIP-2; must match profile. |
| `source` | string | yes | G-strkey of the funding account. |
| `destination` | string | yes | G, M or C address of the recipient. |
| `amount` | string | one of amount/stroops | Use `"10 XLM"` for native or the exact, case-sensitive asset code for issued assets, such as `"10.5 USDC"` with `USDC:<issuer>`. |
| `amount_in_stroops` | decimal string | one of amount/stroops | Raw stroops, no unit; mutually exclusive with `amount`; rejected if zero, negative, malformed, or > i64::MAX. |
| `asset` | string | yes | `"native"`/`"XLM"` or `"CODE:GISSUER"`. |
| `memo_text` | string | no | UTF-8, at most 28 bytes; control characters, Unicode format characters, and line or paragraph separators are refused (`validation.memo_control_character`); mutually exclusive with other memo fields. |
| `memo_id` | integer (u64) | no | Mutually exclusive with other memo fields. |
| `memo_hash_hex` | string | no | 64 hex chars (32 bytes); mutually exclusive. |
| `memo_return_hex` | string | no | 64 hex chars (32 bytes); mutually exclusive. |
| `fee` | string | no | Classic fee selector: `<stroops>`, `auto`, `auto:pNN`. |
| `business_id` | string | on a protected profile | Names the operation; see [Business ids](#business-ids). |

A version 2 policy's `memo_binding` criterion can require an exact memo kind
and value for a destination and its muxed addresses. Preparation evaluates the
parsed memo field; commit evaluates the memo encoded in the envelope. A missing
or different memo refuses `policy.deny.memo_binding_mismatch`.

A simulation returns `{ envelope_xdr, nonce, expires_at_unix_ms, simulation, operational }`. A replay returns status as described under [Business ids](#business-ids).
`operational` is `{ latest_ledger, close_time_unix, close_lag_seconds }`, the
endpoint ledger the shared readiness check observed before the account read.
Commits also enforce the same readiness check after entry/lookup and immediately
before signing. When the policy requires approval for `stellar_pay` or
`stellar_pay_commit`, the response includes an `approval` block carrying
`approval_nonce`, `profile`, `chain_id`, `expires_at_unix_ms`, `reason`, and
`summary`.

### stellar_pay_commit arguments

Repeats the simulate arguments (`chain_id`, `source`, `destination`, `amount` /
`amount_in_stroops`, `asset`, and any memo fields, with the same values as simulate) plus
the binding triple and the optional `approval_nonce`:

| Field | Type | Required | Notes |
| --- | --- | --- | --- |
| `nonce` | string | except on a direct protected commit of stored intent | Base64-url-no-pad nonce from simulate; HMAC-verified against `envelope_xdr`, `expires_at_unix_ms`, and the chain. |
| `expires_at_unix_ms` | integer (u64) | except on a direct protected commit of stored intent | Unix milliseconds at which the nonce expires. |
| `envelope_xdr` | string | except on a direct protected commit of stored intent | Original invocation proof; canonical toolset commits rebuild from stored intent. Envelope-only commits require byte equality. |
| `approval_nonce` | string | when approval required | Wallet-issued approval nonce from the simulate-step `approval` block. |
| `business_id` | string | on a protected profile | The preparation's business id; another id returns `operation.business_id_mismatch`. |

Example simulate then commit:

```json
{ "chain_id": "stellar:testnet", "source": "GABC...SRC", "destination": "GDEF...DST", "amount": "10 XLM", "asset": "native" }
```
```json
{ "chain_id": "stellar:testnet", "source": "GABC...SRC", "destination": "GDEF...DST", "amount": "10 XLM", "asset": "native",
  "nonce": "<from simulate>", "expires_at_unix_ms": 1234567890000, "envelope_xdr": "<from simulate>" }
```

The classic prepare tools check the per-operation fee against the effective
signed/profile `classic_max_fee_per_op_stroops`. Preparation requires a verified
policy on protected profiles. The commit tools `stellar_pay_commit`,
`stellar_create_account_commit`, `stellar_trustline_commit`, and
`stellar_claim_commit` check the fee of the presented envelope before anything
is signed or sent; on protected profiles they require a signed cap even when the
profile sets one. A protected commit of a stored intent checks
the fee of the envelope its preparation returned. A fee above the cap returns
`fees.percentile_exceeds_cap`, and the message names the fee's source. On
protected profiles, a missing required cap returns `validation.classic_fee_cap_required`.
The total contract transfer cap replaces this cap for a payment to a C address.
`stellar_pay_commit` also
witnesses the source trustline of an issued send asset. A payment to a C address
from the asset's issuer has no such trustline. For a G or M address the commit
refuses a failed destination read with that read's own code.

### stellar_create_account / stellar_create_account_commit arguments

Simulate: `chain_id`, `source` (G-strkey funding account), `destination`
(G-strkey new account, must not yet exist), `starting_balance` (decimal + unit,
at least two base reserves, `"1 XLM"`), optional `fee`, and `business_id` on a protected profile.
A smaller starting balance refuses with `validation.starting_balance_below_reserve` before any request.

Commit: repeats `chain_id`, `source`, `destination`, `starting_balance`, plus the
same binding triple (`nonce`, `expires_at_unix_ms`, `envelope_xdr`), the
optional `approval_nonce`, and `business_id` as
`stellar_pay_commit`. A protected commit of an intent stored under `business_id`
omits the binding triple. A `source` that differs from the presented envelope
returns `simulation.divergence` before any request. A compacted stored intent
replays only for a call with its envelope and terms, without a nonce; any other
call refuses with `operation.business_id_conflict`. An operation that stores an
envelope needs the whole triple: changed terms refuse with
`simulation.divergence`, another envelope with `operation.business_id_conflict`. Check `stellar_transaction_status` before using a new ID.

### stellar_balances arguments

| Field | Type | Required | Notes |
| --- | --- | --- | --- |
| `chain_id` | string | yes | |
| `account_id` | string | yes | G-strkey, or M-strkey whose G base account is read; the response echoes the address as given. |
| `assets` | array | no | Each entry `{ "code": "USDC", "issuer": "GA5Z..." }`. Empty/absent returns native XLM only. At most 100 entries, including repeats; excess entries return protocol `invalid_params`. |

Admission precedes account, count, and asset validation. Policy Deny can refuse a read;
RequireApproval proceeds without publishing an approval. Fetch failures use tool-error envelopes.
Account reads accept each requested ledger key at most once. Native trustline entries, substituted accounts or assets, and unrequested, duplicate, or conflicting entries return `network.rpc_response_malformed`.

In each returned `balances` entry, `asset.asset_type` is `native`,
`credit_alphanum4`, or `credit_alphanum12`. Credit assets carry `asset.code`
and `asset.issuer`; native XLM omits both. Codes of 1 to 4 characters use
`credit_alphanum4`; codes of 5 to 12 characters use `credit_alphanum12`.

### stellar_friendbot arguments

| Field | Type | Required | Notes |
| --- | --- | --- | --- |
| `chain_id` | string | yes | Only `stellar:testnet` succeeds. A protected testnet profile returns `profile.protected_writes_unavailable`. On mainnet the dispatch gate answers first: the Noop engine returns `policy.engine_required`, and a V1 denial returns its `policy.deny.*` code. A call the policy allows without `friendbot_url` returns `invalid_params`. Only a call with an explicit allowlisted `friendbot_url` reaches `network.friendbot_mainnet_forbidden`. |
| `account_id` | string | yes | G-strkey to fund. |
| `friendbot_url` | string | no | Friendbot endpoint override. Must be on the allowlist (`friendbot.stellar.org`, `friendbot-futurenet.stellar.org`), else `invalid_params`. Defaults to `https://friendbot.stellar.org` on testnet; mainnet has no default URL. |

### stellar_transaction_status arguments

| Field | Type | Required | Notes |
| --- | --- | --- | --- |
| `chain_id` | string | yes | CAIP-2; must match profile. |
| `tx_hash` | string | one of `tx_hash`/`business_id` | 64 lowercase hex characters: the `details.tx_hash` of an unknown-outcome error. |
| `business_id` | string | one of `tx_hash`/`business_id` | Business id of a retained operation, on either network. With `tx_hash`, both must name the same operation. |
| `retry_recovery` | bool | no | Default `false`. Starts one new bounded evidence run for a stopped protected attempt; it never sends a transaction. |

The selectors follow `stellar-agent tx status --business-id`: neither refuses with `validation.usage_error`, an unknown business id with `operation.unknown`, and two selectors naming different operations with `validation.usage_error`.
A business id alone targets the latest exposed classic hash; without one it reads no network and reports null hash keys.
Every success payload adds `operation`, the stored projection described for [`tx status`](cli-reference.md#tx-status-hash-flags), or `null` for a hash that no retained operation exposed.
A managed attempt also returns `recovery` with typed results, retry class, `earliest_retry_ms` and `next_action`.

A v1 rule set that names tools explicitly must include `stellar_transaction_status` to reconcile timed-out submissions through that server; the server logs `policy.transaction_status_unmatched` at startup when neither that tool nor `*` appears.

## Trustline

| Tool | Purpose | Gating |
| --- | --- | --- |
| `stellar_trustline` | Check issuer consent and available XLM, build the ChangeTrust envelope and mint a single-use nonce. | No signing; no submission. Only an envelope commit consumes the nonce. An approval block includes `profile` and `chain_id`. The pending record names the trustline holder, asset, issuer, and limit. |
| `stellar_trustline_commit` | Recheck issuer, witness, sign, submit. | Signs and submits. Two-phase verb; approval spine. |

### stellar_trustline (simulate) arguments

| Field | Type | Required | Notes |
| --- | --- | --- | --- |
| `chain_id` | string | yes | |
| `from` | string | yes | G-strkey of the account that will hold the trustline. |
| `asset` | string | yes | `"USDC"` (bare code, pin-table resolved) or `"USDC:GISSUER"`, whose code keeps the case as written. A 56-char `C...` SAC address is parsed but deferred and returns a typed error. |
| `limit_stroops` | decimal string | no | Absent/null → protocol default (unlimited, `"9223372036854775807"`). `"0"` removes the trustline; with `CODE:ISSUER` also one of an asset the wallet refuses to open, such as USDT. Accepted range `0..=i64::MAX`. |
| `fee` | string | no | Classic fee selector. |
| `business_id` | string | on a protected profile | Names the operation; see [Business ids](#business-ids). |

Commit: `chain_id`, `from`, plus the binding triple (`nonce`,
`expires_at_unix_ms`, `envelope_xdr`), the
optional `approval_nonce`, and the preparation's `business_id`. The authoritative asset/issuer/limit are re-derived
from `envelope_xdr`, not from caller-supplied args. A protected commit of an
intent stored under `business_id` omits the binding triple and rebuilds the
envelope from that intent.

## Claimable balances

| Tool | Purpose | Gating |
| --- | --- | --- |
| `stellar_claim` | Read the balance and source, preview the claim, select the fee, check policy and eligibility, build the `ClaimClaimableBalance` envelope and mint a nonce. | Preparation never signs or submits. Only an envelope commit consumes this nonce. An approval block includes `profile` and `chain_id`. |
| `stellar_claim_commit` | Recheck record, witness, sign, submit. | Signs and submits. Two-phase verb; approval spine. |

### stellar_claim (simulate) arguments

| Field | Type | Required | Notes |
| --- | --- | --- | --- |
| `chain_id` | string | yes | CAIP-2; must match profile. |
| `balance_id` | string | yes | A `B...` strkey, a canonical 72-hex id, or a bare 64-hex hash. |
| `source_account` | string | no | G-strkey of the claiming account. Defaults to the profile's default MCP signer account when omitted. |
| `fee` | string | no | Per-operation stroops, `auto` or `auto:pNN`. Defaults to the profile bid. |
| `business_id` | string | on a protected profile | Names the operation. See [Business ids](#business-ids). A matching retry can replay a retained claim after the balance leaves or its predicate expires. |

Returns `{ envelope_xdr, nonce, expires_at_unix_ms, preview, operational }`,
with `operational` as for `stellar_pay`. `preview`
carries the balance id (both hex72 and strkey forms), asset code/issuer
(absent for native XLM), `amount_stroops`, `amount_display`, the entry's
claimants, whether `source_account` is a claimant, and the matched predicate
verdict. When policy requires approval for `stellar_claim` or
`stellar_claim_commit`, the response includes an `approval` block with
`approval_nonce` and `expires_at_unix_ms`.

After preview, fee selection and policy, the wallet checks claimant
membership (`claim.not_claimant`), predicate satisfaction
(`claim.predicate_not_satisfied`), non-native trustline state
(`claim.trustline_missing` / `claim.trustline_not_authorized` /
`claim.trustline_limit`), the fee cap (`fees.percentile_exceeds_cap`) and native-XLM fee affordability
(`ledger.insufficient_balance`: claiming credits the account, so only the fee
is checked, never the claimed amount). The trustline must have room for the
claim after subtracting its balance and buying liabilities from its limit.
An issuer that claims its own asset needs no trustline.

### stellar_claim_commit arguments

Repeat `chain_id`. For a stored intent, repeat `balance_id` and the claiming
account (which defaults to the profile signer). The balance ID remains required
when the call also presents the triple. A compacted canonical claim refuses with
`operation.business_id_conflict`. Check `stellar_transaction_status` before using a new ID.
For an envelope commit, `balance_id` and `source_account` are optional.
A different balance or account returns `simulation.divergence`.

| Field | Type | Required | Notes |
| --- | --- | --- | --- |
| `nonce` | string | except on a protected commit of an intent stored under `business_id` | Base64-url-no-pad nonce from `stellar_claim`. |
| `expires_at_unix_ms` | integer (u64) | except on a protected commit of an intent stored under `business_id` | Unix milliseconds at which the nonce expires. |
| `envelope_xdr` | string | except on a protected commit of an intent stored under `business_id` | Base64 envelope from `stellar_claim`; byte-compared against a fresh rebuild. |
| `approval_nonce` | string | when approval required | Wallet-issued approval nonce from the simulate-step `approval` block. |
| `business_id` | string | on a protected profile | The preparation's business id. |

`stellar_claim_commit` re-fetches the claimable-balance entry and re-runs the
claimant, predicate and issued-asset trustline guards against fresh on-chain state.
It includes the current trustline in the witness before signing.
For an issuer that claims its own asset, both omit the trustline.
A rebuilt legacy envelope that does not
byte-match the presented `envelope_xdr` returns `simulation.divergence`.

## Fees

| Tool | Purpose | Gating |
| --- | --- | --- |
| `stellar_fee_stats` | Fetch classic and Soroban inclusion-fee distributions for fee estimation. | Read-only. |

Arguments: `chain_id`, and an optional `rpc_url` override.
The tool accepts `rpc_url` only when its scheme, host, and effective port equal those of an endpoint the active security profile configures: `rpc_url`, `secondary_rpc_url`, or `oracle_provider_url`.
The path may differ.
Any other value, or one with embedded credentials, refuses with `invalid_params`, naming the rule and never the URL.
The primary credential goes only to a URL byte-identical to the stored primary `rpc_url`.
Same-origin path, query, port-spelling, or case changes receive no credential and open no provider keyring entry.
Secondary and oracle URLs do not acquire those roles' credentials.
Without `rpc_url`, the tool reads the context's selected endpoint with its existing primary binding.
An HTTP 401 or 403 answer returns `network.rpc_credential_refused`.

## Smart-account rules

| Tool | Purpose | Gating |
| --- | --- | --- |
| `stellar_rules_list` | Enumerate active context rules on a smart account: `rule_id`, `name`, `context_type_label`, `valid_until`, `signer_count`, `policy_count`, `baseline`, plus `as_of_ledger`. `baseline` is the rule's signer-set baseline in the profile's audit log (`none`, `v1`, `v2`, `unreadable`, or `unknown` when the log cannot be opened); a rule reporting `none` refuses signing until its baseline is recorded. An integrity error in the log refuses the listing with `sa.audit_log`. A rule the shared context-rule decoder refuses fails the listing, and so `stellar_rules_get` for every rule of the account, with `sa.deployment_failed` naming the rule id. | Read-only. Requires `source_account` under protection. Fixed scan `[0, 50)`. |
| `stellar_signed_intents_list` | List the profile's signed smart-account intents from the verified window state, with status, legs and accounting horizon. | Read-only. The policy gate decides the call. An unreadable window store refuses with `submission.record_unavailable`. |
| `stellar_approval_status` | Inspect retained consent by `approval_id`, the public approval nonce. The chain comes from the active profile; no `chain_id` argument is accepted. See [`approve status`](cli-reference.md#approve-status-approval_id) for fields and refusals. | Read-only; no consumption, collection, repair, or retry authority. The policy gate runs before the view. A V1 rule set without a rule for `stellar_approval_status` refuses it with `policy.deny.no_matching_rule`. |
| `stellar_rules_get` | Read one context rule's metadata and signer-set `baseline`, its policies (`address`, `identified_kind`), and, when exactly one policy identifies as `spending-limit`, the budget snapshot. A rule holding a signer the wallet cannot decode is refused with `sa.deployment_failed`. An integrity error in the log refuses the call with `sa.audit_log`. | Read-only. Requires `source_account` under protection. Enumerates to the profile bound, default 50; incomplete scans refuse `sa.deployment_failed`. |

Both tools accept optional `source_account`. Protected profiles, including protected testnet, require it at runtime.
Omission or JSON null uses the interop deployer only on standard testnet. Non-string values fail deserialization before handler entry. Direct transport reports a tool error; delegated calls return `INVALID_PARAMS` (-32602).
Every supplied string must be an exact G-strkey; empty, padded, malformed, C and M values refuse without echoing the input.
Missing protected sources and invalid strings refuse with `INVALID_PARAMS` before full handler dispatch, audit opening and RPC work.
The selected account supplies every simulation for the read. No signing or debit occurs.
MCP get enumerates to the profile's `smart_account_max_context_rule_scan_id`, default 50, and refuses incomplete enumeration with `sa.deployment_failed`.
A completed scan without the requested rule returns `sa.rule_not_found`.

`stellar_rules_list` and `stellar_rules_get` are grantable to a toolset via the `read-rules` capability token,
separately from `read-balance` (see [Toolsets](toolsets-feature.md)). The outer gate runs first; actual-mainnet toolsets still refuse these non-payment actions.

### stellar_rules_list arguments

| Field | Type | Required | Notes |
| --- | --- | --- | --- |
| `chain_id` | string | yes | |
| `smart_account` | string | yes | Smart-account contract C-strkey. |
| `source_account` | string or null | under protection | Exact funded G-strkey for all simulations. Standard testnet defaults when omitted or null. |

Scans the fixed range `[0, 50)`, ignoring the profile scan setting. Returns `{ rules: [{ rule_id, name, context_type_label,
valid_until, signer_count, policy_count, baseline }], as_of_ledger }`.

### stellar_rules_get arguments

| Field | Type | Required | Notes |
| --- | --- | --- | --- |
| `chain_id` | string | yes | |
| `smart_account` | string | yes | Smart-account contract C-strkey. |
| `source_account` | string or null | under protection | Exact funded G-strkey for all simulations. Standard testnet defaults when omitted or null. |
| `rule_id` | integer (u32) | yes | Context rule id to read. |

Returns the list fields for that one rule, plus `expires_in_ledgers`
(derived from `valid_until − as_of_ledger` when `valid_until` is set),
`policies: [{ address, identified_kind }]` (`identified_kind` is
`"threshold"` for the simple-threshold policy, `"spending-limit"`, or
`"unknown"`. A weighted-threshold policy, any other code hash, and an absent hash report
`"unknown"`; an RPC error during classification fails the call with
`sa.deployment_failed`), and, when exactly one
policy identifies as `spending-limit`, a `spending_limit` block:
`{ spending_limit, period_ledgers, in_window_spent, remaining_budget,
as_of_ledger }`. `spending_limit`, `in_window_spent`, and `remaining_budget`
are decimal strings (i128, stroops); `period_ledgers` and `as_of_ledger` are
integers (u32).

`in_window_spent` and `remaining_budget` are exact only as of
`as_of_ledger`: forward ledger movement only grows headroom (older spend
entries fall out of the rolling window), but an intervening spend shrinks
it: the numbers are a point-in-time estimate, not a guarantee for a future
submission, which can still fail `SpendingLimitExceeded`.

## Agent-proposed context rules

| Tool | Purpose | Gating |
| --- | --- | --- |
| `stellar_rule_create` | Standard testnet only. Resolve and simulate an `add_context_rule` installation you are proposing (signers, policies, context, name, expiry, `auth_rule_ids`), and park it as a pending approval. A delegated signer is a G-strkey account or a C-strkey contract address. Install and simulation refuse an invalid simple-threshold parameter with `sa.simple_threshold_install_refused`. A duplicate policy address or two simple-threshold policies refuse with `sa.deployment_failed` at phase `build`. `stellar_rule_create` refuses empty `external` key data, duplicate signers, and malformed passkey metadata as invalid parameters before audit and the policy gate. These input validation answers for `stellar_rule_create` apply to a direct call on a server that is not mainnet and not halted and whose profile is not protected. On the toolset route and on a halted or protected profile, an earlier refusal can answer first. Passkey metadata needs an unpadded base64url key of 65 bytes starting with `0x04` and a credential id of 1 to 191 bytes. The rebuilt commit definition is checked before attestation and spending; a malformed definition refuses with `simulation.divergence: snapshot reconstruction failed` and leaves the approval unspent. | No signing; no submission. Always mints an `approval_nonce`. Response includes top-level `profile` and `chain_id`. |
| `stellar_rule_create_commit` | Standard testnet only. Recompute the digest from the stored snapshot, then verify the operator's attestation over the resolved definition through a dedicated gate. Operator attestation is always required, regardless of the policy verdict. Drains the audit outbox, loads the signer, builds the manager, and runs the local install checks before spending, without taking a rule lock (leaving the approval unspent on refusal). It then spends the approval before rule locks, deadline-bounded baseline reads, signing, and RPC calls start, so any post-spend outcome (including a `rule_lock` timeout, `baseline_read` deadline, signer failure, or RPC failure) leaves the approval spent. While the nonce marker is held, a direct retry returns `policy.approval_consumed`. See [stellar_rule_create_commit arguments](#stellar_rule_create_commit-arguments) for the refusals. | Signs and submits. Two-phase verb; approval spine. ALWAYS requires operator attestation, regardless of any policy verdict. |

You never hold rule-write authority. `stellar_rule_create` resolves and
simulates; commit installs only with the operator's attestation over the exact
definition. Approval surfaces (CLI, loopback inbox, or remote inbox) render
every signer, every policy, the context, and a callout for `Default`
(account-wide authority). A policy engine `Allow` verdict cannot skip
attestation. This pair requires standard testnet.

On an unhalted mainnet server, both tools return `network.mainnet_write_forbidden`
before parsing or other effects. Protected testnet returns
`profile.protected_writes_unavailable`. Both toolset actions refuse before
the outer policy gate and approval lookup. On unhalted standard testnet,
a direct call with `chain_id=stellar:mainnet` returns JSON-RPC error -32602.
Without a durable nonce marker, a live consumed rule proposal returns
`policy.approval_consumed` at direct commit; a consumed entry from another
operation returns `policy.approval_required`. The toolset resolver keeps its
wrong-kind invalid-parameter error.

An External-Ed25519 rule key on a scoped `CallContract` rule supports the
CLI `smart-account execute` verb. The operator or an out-of-process agent
runtime runs it. See [Agent-signed execute](smart-accounts.md#agent-signed-execute).
You cannot submit under such a rule through this MCP connection.
This MCP catalog has no arbitrary-invocation tool because that call would
have no meaningful preview for operator consent.

### stellar_rule_create arguments

| Field | Type | Required | Notes |
| --- | --- | --- | --- |
| `chain_id` | string | yes | |
| `smart_account` | string | yes | Smart-account contract C-strkey. |
| `context` | string | no | `"default"` (default), `"call-contract:<C-strkey>"`, or `"create-contract:<64-hex-wasm-hash>"`. |
| `name` | string | yes | 1 to 20 bytes (OZ cap). |
| `valid_until` | integer (u32) | no | Ledger sequence at which the rule expires; omit for permanent. |
| `signers` | array | yes | At least one entry (OZ cap 15). A delegated entry is `{"kind": "delegated", "address": <G-strkey or C-strkey>}`: an account, or a contract whose own authorization decides for the signer. An external entry is `{"kind": "external", "verifier": <C-strkey>, "pubkey_data_hex": <hex>}`, and a passkey entry is `{"kind": "webauthn", "credential_name": <name>}`, resolved from the passkey store at propose time. |
| `policies` | array | no | Up to 5. Each is `{"kind": "raw", "policy_address": <C-strkey>, "install_param_xdr_b64": <base64>}` or `{"kind": "spending_limit", "limit_stroops": <decimal string>, "period_ledgers": <u32>, "policy_address": <C-strkey, optional>}`. |
| `auth_rule_ids` | array of integer | no | One to eight ids; defaults to `[0]` (the bootstrap rule). Empty or oversized lists refuse as invalid parameters before audit and dispatch. These input validation answers for `stellar_rule_create` apply to a direct call on a server that is not mainnet and not halted and whose profile is not protected. On the toolset route and on a halted or protected profile, an earlier refusal can answer first. |
| `accept_mutable_verifier` | bool | no | Opt in to a mutable verifier/policy contract: an admin/owner key, or an owner-managed external-reference executable. Rendered as a warning on every approval surface when set. An external reference is pinned by owner, tag and full resolved hash (listed in `pinned_verifier_executable_refs` / `pinned_policy_executable_refs`; the full pinned hashes are in `pinned_verifier_wasm_hashes` / `pinned_policy_wasm_hashes`), and signing refuses when any of them or the executable kind changes; `accept_unknown_verifier` is also required when the resolved hash is outside the allowlist. Does not admit an external reference with no live tag entry, an undecodable instance, a contract with no Wasm code, a non-Wasm executable, or an executable that changed during install (`sa.contract_instance_unsupported`). |
| `accept_unknown_verifier` | bool | no | Opt in to a verifier/policy wasm hash outside the compile-time allowlist. Rendered as a warning when set. |
| `accept_no_delegated_fallback` | bool | no | Required `true` when the signers include an `external` or `webauthn` entry and no `delegated` account (G-strkey): such a rule has no ed25519 fallback if the passkey device is lost. A contract delegate is not a fallback signer. |

Returns `{ approval_nonce, expires_at_unix_ms, requires_operator_approval,
proposal_sha256_hex, summary: { context_type_label, name, signer_count,
policy_count, auth_rule_ids, summary_line } }`. `approval_nonce` is always
present: unlike `stellar_pay` / `stellar_claim`, there is no envelope
fallback for the commit step, so the pending approval is the sole carrier of
the resolved definition.

### stellar_rule_create_commit arguments

| Field | Type | Required | Notes |
| --- | --- | --- | --- |
| `chain_id` | string | yes | |
| `approval_nonce` | string | yes | From `stellar_rule_create`'s response. REQUIRED (not optional, unlike the pay/claim commit pair). |
| `approval_attestation` | string | yes | Attestation blob the operator's `approve` produced. The commit verifies it on every call, whatever `requires_operator_approval` reports. |

Returns `{ rule_id, tx_hash }` on success. A dedicated attestation gate
recomputes the digest from the stored snapshot before installing.
A mismatch refuses with `simulation.divergence` regardless of the policy verdict.

Before spending, the commit takes no rule lock and runs these checks: audit
outbox drain, enrolled signer load, manager construction, and the local install
checks (mainnet-endpoint refusal, definition checks, witness configuration,
smart-account validation, and stored non-zero auth-rule baselines); any refusal
there leaves the approval unspent. The commit then spends the approval in the
active keyring backend before rule locks, deadline-bounded
baseline reads, signing, and RPC calls start, and any refusal after the spend
(such as a `rule_lock` timeout, `baseline_read` deadline, signer failure, or RPC
failure) leaves the approval spent. Restoring the pending store or moving the
clock back does not re-arm it.
The commit refuses with `approval.spent_record_unavailable` and installs nothing
when the spent record cannot be read or written, or does not parse.
A matching protected nonce marker returns `policy.approval_consumed`
on both commit routes and toolset invoke even while the winner holds the
spent-record or pending-store lock. Without that evidence, an
unavailable lock refuses with `approval.spent_record_unavailable`.
It refuses the same way when the record lacks room for both consumption markers.
A lapsed payload refuses with `policy.approval_required`.
A marker-write error leaves the pending entry unconsumed but
can leave the marker stored. A stored marker keeps the approval spent, so a
pending entry can already be spent. A commit that stores the record and then
cannot update the pending store refuses with `approval.record_failed` and
installs nothing. The approval stays spent. While its nonce marker is held, a
direct commit retry with the same spent approval returns
`policy.approval_consumed` whether the install confirmed, failed, or lost its
confirmation. A pruned marker leaves `policy.approval_required`. Toolset
invoke checks protected evidence before pending and applies the protected
clock floor to retained entries. Without a nonce marker, a collected entry
returns `toolset.gated_missing_approval_nonce`. After a failed install, call `stellar_rules_list` for
the account before proposing the rule again. Audit access, signer access, and local
install checks run without approval store locks. The commit revalidates the current entry and protected floor
under both locks, using the current entry's expiry and a fresh clock read.
It holds both locks through marker publication and consume.
A clock read failure returns JSON-RPC error -32603 with a `clock_error:` message
and publishes no markers.

Install and simulation refuse an invalid simple-threshold parameter with `sa.simple_threshold_install_refused`. A duplicate policy address or two simple-threshold policies refuse with `sa.deployment_failed` at phase `build`.

`stellar_rule_create` refuses empty `external` key data, duplicate signers, and malformed passkey metadata as invalid parameters before audit and the policy gate. These input validation answers for `stellar_rule_create` apply to a direct call on a server that is not mainnet and not halted and whose profile is not protected. On the toolset route and on a halted or protected profile, an earlier refusal can answer first. Passkey metadata needs an unpadded base64url key of 65 bytes starting with `0x04` and a credential id of 1 to 191 bytes. The rebuilt commit definition is checked before attestation and spending; a malformed definition refuses with `simulation.divergence: snapshot reconstruction failed` and leaves the approval unspent.

Every non-zero `auth_rule_ids` entry first passes the pre-submission checks, and a refusal signs nothing. Baseline and comparison refusals are `sa.signer_set_missing_baseline`, `sa.signer_set_diverged`, `sa.audit_log`, and `network.rpc_divergence`. Lock timeout is `sa.auth_entry_construction_failed` at stage `rule_lock`. A deadline that elapses during the baseline read or the comparison uses that code at `baseline_read` or `signer_set_compare`. Pin refusals are `sa.verifier_hash_drift`, `sa.policy_hash_drift`, `sa.pinned_policy_absent`, `sa.policy_pin_missing` (a live policy under a pin record that pins no policy), `sa.pinned_verifier_absent`, `sa.verifier_wasm_revoked`, `sa.verifier_wasm_retired`, `sa.wasm_pin_incomplete` (a pin record of eight-byte hash prefixes, which no flag bypasses; reinstall the rule through rule 0), and `sa.pin_check_unavailable`. Every pin comparison covers all 32 bytes of the code hash. A version 1 authorizing rule compares through its projection. Its own refusals are `sa.threshold_policy_not_installed`, `sa.threshold_policy_identification_failed`, and `sa.deployment_failed`. After the install confirms, the observed rule's signer identities and simple threshold must equal the proposal's. That observation is recorded as the rule's signer-set baseline. The name, context, expiry, and other policy attachments are not compared. Otherwise the rule stays on chain without a baseline, and the tool returns `sa.install_state_mismatch` or `sa.baseline_write_failed` with the transaction hash.

When the audit log refuses the created row or an override row of a confirmed install, the tool returns `sa.pin_record_write_failed` with the transaction hash. The rule is on chain; do not install it again. The operator runs `stellar-agent smart-account rules verify-pins --account <C_STRKEY> --rule-id <ID>` with the profile and network of the call. If it reports `drift` or `no_pin`, the operator reviews the intended code and reinstalls the rule through another rule such as rule 0. If it reports `unavailable`, the operator removes the cause that `unavailable_wire_code` names and runs the check again. Without the created row, later signatures under the rule run without a code comparison.

`sa.pinned_verifier_absent` names an authorizing rule holding an External signer
whose verifier its pin record does not pin. The operator runs
`smart-account signers refresh --rule-id N`.

`sa.verifier_wasm_revoked` and `sa.verifier_wasm_retired` name an authorizing
rule whose pin record pins a verifier hash the allowlist marks revoked or
retired. No flag overrides them, and they write no drift row. The operator
moves the rule with `smart-account migrate-verifier` or removes it.

## DeFi

| Tool | Purpose | Gating |
| --- | --- | --- |
| `stellar_defindex_vault_deposit` | Deposit into a DeFindex vault behind an ordered trust gate (vault WASM-hash pin, role and asset disclosure, upgradable-flag check), then a smart-account submit. | Signs via the smart account and submits; policy gate. |
| `stellar_defindex_vault_withdraw` | Withdraw from a DeFindex vault by redeeming shares, behind the same trust gate. | Signs via the smart account and submits; policy gate. |
| `stellar_dex_trade` | Soroswap router-direct swap behind a venue allowlist, router WASM-hash pin, and on-chain slippage re-verify, then a smart-account submit. | Signs via the smart account and submits; policy gate. |
| `stellar_dex_quote` | On-chain Soroswap `router_get_amounts_out` quote for a token path. | Read-only. |

### stellar_defindex_vault_deposit arguments

| Field | Type | Required | Notes |
| --- | --- | --- | --- |
| `chain_id` | string | yes | |
| `vault_address` | string | yes | DeFindex vault C-strkey. |
| `from_address` | string | yes | Wallet smart-account address (C-strkey). |
| `amounts_desired` | array (i128 decimal strings) | yes | One per vault asset, in declaration order. No negative value, at least one positive. A raw JSON number is rejected. |
| `amounts_min` | array (i128 decimal strings) | yes | Same length; zero = no slippage protection (not defaulted). A raw JSON number is rejected. |
| `invest` | bool | no | Auto-invest after deposit; default `false`. |
| `override_upgradable` | bool | no | Proceed on an upgradable vault; WASM-pin refusal stays non-overridable. |
| `secondary_rpc_url` | string | no | On standard testnet, this overrides the secondary endpoint. If omitted, the tool uses the profile endpoint. Credentials are refused. A mainnet profile refuses the call at entry with `network.mainnet_write_forbidden`. Protected testnet refuses at entry with `profile.protected_writes_unavailable`. |

### stellar_defindex_vault_withdraw arguments

| Field | Type | Required | Notes |
| --- | --- | --- | --- |
| `chain_id` | string | yes | |
| `vault_address` | string | yes | DeFindex vault C-strkey. |
| `from_address` | string | yes | Wallet smart-account address (C-strkey). |
| `withdraw_shares` | i128 decimal string | yes | Vault shares to redeem. A raw JSON number is rejected. |
| `min_amounts_out` | array (i128 decimal strings) | yes | One per asset in `total_managed_funds` order; zero = no slippage protection (not defaulted). A raw JSON number is rejected. |
| `override_upgradable` | bool | no | |
| `secondary_rpc_url` | string | no | On standard testnet, this overrides the secondary endpoint. If omitted, the tool uses the profile endpoint. Credentials are refused. A mainnet profile refuses the call at entry with `network.mainnet_write_forbidden`. Protected testnet refuses at entry with `profile.protected_writes_unavailable`. |

### stellar_dex_trade arguments

| Field | Type | Required | Notes |
| --- | --- | --- | --- |
| `chain_id` | string | yes | `stellar:testnet` on standard testnet. Protected testnet refuses with `profile.protected_writes_unavailable`. |
| `from_address` | string | yes | Wallet smart-account address (C-strkey). |
| `qty_in` | i128 decimal string | yes | Positive input amount, native base units (7-decimal). A raw JSON number is rejected. |
| `qty_out_min` | i128 decimal string | yes | Absolute minimum output (non-negative integer, not a percent). A raw JSON number is rejected. |
| `path` | array (string) | yes | Two to five tokens. First element input token, last output token; each a C-strkey, `"native"`, or `"CODE:ISSUER"`. |
| `deadline` | integer (u64) | no | Unix seconds, 1 to 3600 seconds ahead. The tool sets the default after settling open reservations and returns the effective value in `preview.deadline` even when omitted (default `now + 300s`). |
| `secondary_rpc_url` | string | no | On standard testnet, this overrides the secondary endpoint. The argument or the profile must supply a secondary on another host before policy evaluation. Credentials are refused. A mainnet profile refuses the call at entry with `network.mainnet_write_forbidden`. |

### stellar_dex_quote arguments

`chain_id`, `qty_in` (i128 input amount, decimal string; a raw JSON number is
rejected), `path` (same format as `stellar_dex_trade.path`).

Response fields `qty_in`, `expected_out`, and each element of `amounts` are
decimal strings, not JSON numbers.

## SEP-43 (wallet interface)

| Tool | Purpose | Gating |
| --- | --- | --- |
| `stellar_sep43_get_address` | Return the active wallet address. | Read-only. |
| `stellar_sep43_get_network` | Return the active network name and passphrase. | Read-only. |
| `stellar_sep43_sign_transaction` | Sign a `TransactionEnvelope` XDR; return `signedTxXdr` and `signerAddress`. | Signs; no submit. Each payment decided by its payment tool's rule and charged at signing. Another source's operations count only when its signer set lists the wallet key. Audit pre-flight + `opaque_payload_signed` row with the allowed legs. Approval: first call returns `approval`; the attested repeat signs and spends it. |
| `stellar_sep43_sign_auth_entry` | Sign the base64 `HashIdPreimage` of a Soroban authorization entry (envelope type 9, or type 10 bound to the signing key's account); return the raw signature as `signedAuthEntry` and `signerAddress`. | Signs; no submit. Decides each token transfer the signer's account authorizes under the `stellar_pay_commit` rule and charges it before signing. Audit pre-flight + `opaque_payload_signed` row with the allowed legs. Approval requirements refuse with `policy.approval_required_unsupported`. |
| `stellar_sep43_sign_message` | Sign an arbitrary UTF-8 message via `SHA-256("Stellar Signed Message:\n" + message)` then ed25519; return `signedMessage` (base64) and `signerAddress`. | Signs without submitting. Refuses an overlaid or out-of-scope signer. Requires the audit chain key (refuses `audit.chain_key_unavailable` before signing) and records an `opaque_payload_signed` audit row. |
| `stellar_sep43_sign_and_submit_transaction` | Sign a `TransactionEnvelope` XDR, submit, poll until confirmed; return `signedTxXdr`, `txHash`, `status`. | Signs and submits; policy gate. Each payment decided by its payment tool's rule and charged before signing; another source's operations count only when its signer set lists the wallet key; the pending row carries the allowed legs. Approval: first call returns `approval`; the attested repeat submits and spends it. |

All four SEP-43 signing tools refuse a mainnet profile with
`network.mainnet_write_forbidden` and a protected testnet profile with
`profile.protected_writes_unavailable` before anything else.

Both transaction tools decide every payment, path payment, claimant, account
creation, trustline, claim and wallet-authorized token transfer under the rule
of its payment tool, with the signed asset, amount, recipient and memo. Offers,
pool deposits, sponsorship, wallet clawbacks and contract calls the wallet
cannot value need `allow_opaque_signing = true` on the tool's own rule. Account
merges and signer or threshold changes always refuse with
`policy.deny.unsizable_value_effect`. A wallet-paid fee passes the classic
per-operation cap. A resource transaction's full fee passes the contract
transfer fee cap, 1,000,000 stroops without a signed cap. A larger fee
refuses with `validation.contract_transfer_fee_exceeded`. The usage is charged before the signer loads and stays
charged through a signer, signing or send failure; each sign-only call charges
again.

Arguments:

- `stellar_sep43_get_address`, `stellar_sep43_get_network`: optional `chain_id`
  only (defaults to profile chain, validated when supplied).
- `stellar_sep43_sign_transaction`, `stellar_sep43_sign_and_submit_transaction`:
  required `chain_id`, required `transaction_xdr` (base64); optional
  `network_passphrase` and optional `address` (G-strkey signer; must match the
  enrolled signer when supplied); optional `approval_nonce` for the repeat after
  an `approval` response. A
  transaction of one payment, path payment, account creation or trustline
  change that needs approval returns `{ "approval": { approval_nonce, profile,
  chain_id, expires_at_unix_ms, reason, instructions } }` and signs nothing.
  After `stellar-agent approve --id <nonce> --profile <name>`, repeat the same
  `transaction_xdr` with `approval_nonce`. Other shapes refuse with
  `policy.approval_required_unsupported`.
- `stellar_sep43_sign_auth_entry`: required `chain_id`, required `auth_entry_xdr`
  (the base64 `HashIdPreimage` of the authorization entry, envelope type 9 or
  10; a type 10 preimage must be bound to the signing key's account); optional
  `network_passphrase`, optional `address`. Returns the raw signature the
  requester assembles into the entry. Each `transfer`, `transfer_from`,
  `approve`, `burn` or `burn_from` the signing account authorizes is a payment
  of the contract asset under the `stellar_pay_commit` rule, without a memo.
  Another call in the tree needs `allow_opaque_signing = true` on the tool's
  rule. The address forms of the preimage are checked before the policy, the
  rest of the preimage after it. A profile signer that is not a G-strkey
  refuses with `sep43.invalid_address` only when the call gives an `address`,
  and with `policy.engine_required` without one.
- `stellar_sep43_sign_message`: required `chain_id`, required `message` (UTF-8
  string); optional `network_passphrase`, optional `address`.

The optional `network_passphrase` is validated as a caller-intent gate
(fail-closed `InvalidNetworkPassphrase` on mismatch); it is not mixed into the
signed bytes.

Both `stellar_sep43_sign_message` and `stellar_sep53_sign_message` use these
refusals before loading the signer:

| Code | Meaning |
| --- | --- |
| `network.mainnet_write_forbidden` | The selected profile is mainnet. |
| `profile.protected_writes_unavailable` | This action is unsupported on protected testnet. |
| `profile.protections_enablement_invalid` | Check the binding named in the message. If the stored profile gained mainnet protections, restart the command or server. |
| `profile.non_overlayable_field` | Message signing requires `mcp_signer_default` from the profile file. Unset `STELLAR_AGENT_MCP_SIGNER_DEFAULT`. |
| `profile.key_scope_conflict` | The signer entry or its enrolled-identity entry is out of scope, shared with a sibling, or collides with another entry of this profile, or the signer account is the signer account of a profile with mainnet protections in the same data root (`mainnet_signer_identity`). |
| `profile.key_scope_conflict` | A sibling, selected document, or profiles directory cannot be read for the scope check, or a sibling declares an invalid `protections` value. |
| `audit.chain_key_unavailable` | The audit writer cannot be acquired before signing. The error identifies the recovery. |

After the protected-profile check, the tool's own rule decides the call; a policy
denial or an approval requirement refuses before the checks below it in the
table.

Message scope checks apply on every chain within the selected data root.
Each successful signature writes one `opaque_payload_signed` audit row with
the redacted SEP-53 digest and signer. The row contains neither the message nor
the signature. A post-signature append failure warns and preserves the result.

## SEP-45, SEP-47, SEP-48, SEP-53

| Tool | Purpose | Gating |
| --- | --- | --- |
| `stellar_sep47_discover` | Read the `contractmetav0` `sep` meta entry of a contract and return the SEPs it claims. | Read-only. |
| `stellar_sep48_preview_invocation` | Fetch the on-chain contract spec and render typed argument names and JSON values for an `InvokeHostFunction`, from a transaction XDR or a contract id plus function name. | Read-only. |
| `stellar_sep53_sign_message` | Sign a prefixed message: `SHA-256('Stellar Signed Message:\n' + message)` then ed25519; return base64 signature and signer public key. Uses the same digest and signature bytes as SEP-43 `signMessage`. | Signs without submitting. Refuses mainnet and protected testnet before key access. Refuses an overlaid or out-of-scope signer. Requires the audit chain key (refuses `audit.chain_key_unavailable` before signing) and records an `opaque_payload_signed` audit row. |
| `stellar_sep53_verify_message` | Verify a SEP-53 base64 signature against a G-strkey public key and message. | Read-only; no keyring. |

Arguments:

- `stellar_sep47_discover`: required `contract_id` (C-strkey), required
  `chain_id`.
- `stellar_sep48_preview_invocation`: required `chain_id`; either
  `transaction_xdr` (base64, auto-decodes contract/function/args) OR
  `contract_id` plus `function`.
- `stellar_sep53_sign_message`: required `chain_id`, required `message`; optional
  `message_encoding`. Returns `{ signature (base64), signer_public_key (G-strkey),
  message_encoding }`.
- `stellar_sep53_verify_message`: required `chain_id`, `message`, `signature`
  (base64), `public_key` (G-strkey); optional `message_encoding`.

SEP-45 is the contract-account authentication scheme used by the SEP-10/45 JWT
that `stellar_sep24_interactive_url` consumes; it has no standalone tool.

`stellar_sep47_discover` and `stellar_sep48_preview_invocation` read with the RPC
credential of the profile. A missing credential refuses with
`auth.keyring_not_found`, and an unusable one with
`network.rpc_credential_refused`, before any request. An endpoint that answers
HTTP 401 or 403 also refuses with `network.rpc_credential_refused`.

## SEP-6, SEP-7, SEP-24

| Tool | Purpose | Gating |
| --- | --- | --- |
| `stellar_sep6_deposit_info` | SEP-6 anchor capability discovery: `GET /info` only. Returns decoded capabilities including `authentication_required` per asset, and `warnings`. Never calls `/deposit`, `/withdraw`, or any KYC endpoint. | Read-only. |
| `stellar_sep7_parse_uri` | Parse an inbound `web+stellar:tx?...` or `web+stellar:pay?...` URI into a structured preview, optionally fetching `stellar.toml` and verifying the ed25519 origin signature. The preview names the origin domain only when that signature is verified. Never auto-signs or auto-POSTs. | Read-only. |
| `stellar_sep24_interactive_url` | SEP-24 interactive deposit/withdraw hand-off: resolve the transfer server, POST the interactive endpoint with a SEP-10/45 JWT, return the interactive URL, transaction id, a hand-off note, and `warnings`. The URL is HTTPS; the note names a host outside the anchor domain. Never opens or scrapes the URL; never transmits KYC fields. | This tool neither signs nor submits. It has no approval route: when the policy requires approval, it returns `policy.approval_required_unsupported` before any anchor request. It works only on standard testnet. There, under a last rule that requires approval for every tool, it needs an `allow` rule before that rule, because the first match wins. Mainnet and protected testnet profiles refuse it before any anchor request: with `network.protected_write_refused` without write evidence, as on mainnet in builds without `mainnet-write`, and with `policy.deny.no_matching_rule` otherwise, because no policy can enable this tool for them. |

Both anchor tools refuse an anchor that declares another network than `chain_id`
with `sep24.chain_anchor_network_mismatch`. `warnings` is an array of strings. It
is empty after a match and says otherwise that the network of the anchor was not
checked. Show the `warnings` of `stellar_sep24_interactive_url` to the person
before they open the URL.

Arguments:

- `stellar_sep6_deposit_info`: required `chain_id`; one of `anchor_domain` or
  `transfer_server`; optional `asset_code`, optional `lang`.
- `stellar_sep7_parse_uri`: required `chain_id`, required `uri`; `verify_origin`
  (bool).
- `stellar_sep24_interactive_url`:

| Field | Type | Required | Notes |
| --- | --- | --- | --- |
| `chain_id` | string | yes | |
| `anchor_domain` | string | one of domain/server | Resolve `TRANSFER_SERVER_SEP0024`; takes precedence if `transfer_server_sep0024` is also given. |
| `transfer_server_sep0024` | string | one of domain/server | Direct HTTPS URL; used when `anchor_domain` is omitted. |
| `operation` | string | yes | `"deposit"` or `"withdraw"`. |
| `asset_code` | string | yes | |
| `asset_issuer` | string | no | G-strkey. |
| `account` | string | no | Classic, contract, or muxed account id. |
| `deposit_hint` | string | no | Pre-fill amount; positive decimal string in `asset_code` units (sent to the anchor as the `amount` form param). |
| `lang` | string | no | RFC 4646. |
| `claimable_balances_ok` | bool | no | Sent to the anchor as `claimable_balance_supported`. |
| `jwt` | string | yes | SEP-10 or SEP-45 Bearer JWT from the anchor web-auth flow. Never logged. |

## x402

Both x402 payment tools use the retained mainnet payment flow on protected testnet in either build.
On a protected profile, reuse the same `business_id` to resume a pending payment or retrieve its recorded outcome.

Both payment tools accept G, C, M and W payees and retain mux ids throughout
the payment. W requires protocol 30 or later and a facilitator that accepts it.
The W endpoint check runs before policy, business records, approvals and SEP-10.
Without a complete standard testnet proof, both tools preserve `x402.muxed_contract_protocol_unsupported` on refusal.
The authenticated tool compares M anchoring by its base G; C and W remain
`unknown`. Protected approval covers the full address and id. Standard-testnet RequireApproval queues an intent for owner approval.

| Tool | Purpose | Gating |
| --- | --- | --- |
| `stellar_x402_create_payment` | Construct and sign an x402 v2 Exact Stellar `PAYMENT-SIGNATURE` from a `PaymentRequirements` object; obtain the cross-check witness before signing; return the payment signature, its fields, and `cross_check`. On an admitted protected server, an Allow rule releases the authorized payment payload in one call. Under RequireApproval, call 1 returns approval instructions, and call 2 verifies approval and releases the payload. | Signs the payment authorization entry; does not submit. |
| `stellar_x402_parse_receipt` | Decode an x402 v2 `PAYMENT-RESPONSE` into a structured settlement receipt. | Read-only; no keyring, no network. No `chain_id`. |
| `stellar_x402_authenticated_payment` | Run a SEP-10 identity gate against a `home_domain` (stellar.toml, SSRF bind, ephemeral challenge/response, JWT), then construct the `PAYMENT-SIGNATURE` with the cross-check witness. Any identity failure aborts before payment. On an admitted protected server, an Allow rule releases the authorized payment payload in one call. Under RequireApproval, call 1 returns approval instructions, and call 2 verifies approval and releases the payload. The signing call signs and submits the bound SEP-10 challenge before payment construction. | Signs the payment authorization entry; does not submit. |

Arguments:

- `stellar_x402_create_payment`: required `payment_required` (base64
  `PAYMENT-REQUIRED` header value OR raw JSON `PaymentRequirements`) and
  `chain_id` (`stellar:testnet` or `stellar:mainnet`, checked after the
  requirements). Optional `address` (G-strkey signer; must match the enrolled
  signer when supplied), and `approval_nonce`. On protected profiles
  `business_id` is required (see [Business ids](#business-ids)). Omit
  `approval_nonce` for call 1 and, under RequireApproval, supply it for call 2.
- `stellar_x402_parse_receipt`: `payment_response` only (base64 / JSON). No
  `chain_id`.
- `stellar_x402_authenticated_payment`: required `payment_required`, `chain_id`
  (as above) and `home_domain` (the SEP-10 counterparty domain). Optional
  `address` and `approval_nonce`. A protected profile requires
  `business_id`. Standard testnet validates and echoes a supplied id.

Both payment tools validate the requirements in full before the dispatch gate
and consume no spending window on a refusal. They lazily build one primary RPC
client from the profile (zero clients for local no-read approval preparation)
and share one lazily started 30-second early readiness deadline across W-payee
eligibility, payer preparation, and execution entry (primary identity, W-payee
protocol, and shared operational readiness before SEP-10 and spending-window
admission). The profile's `submit_timeout_seconds` bounds signed re-simulation.
When the amount reaches the asset's cross-check threshold and the profile names
an oracle, a second client simulates the same unsigned transfer before the payer
signs. The oracle client is prepared before the signer load.
Identity, readiness (`network.endpoint_not_ready`), deadline/margin
(`network.protected_authorization_refused`), and clock (`wallet.clock_error`)
refusals keep their typed wire codes through both tools.
A witness refusal answers `simulation.divergence`, `network.witness_unavailable`,
`network.rpc_credential_refused`, or the oracle credential read's keyring code
(`auth.keyring_*`). The authenticated tool answers other genuine build failures
with `x402.payment_build_failed`. Results carry `cross_check`. On standard testnet, a
failure after admission keeps the admitted spend.

On a protected profile both payment tools read the enrolled payer for `minimum_reserve` and `balance_floor`. That read rests on the primary endpoint alone, because the x402 witness does not cover the payer's account. On standard testnet `minimum_reserve` fails closed and a matched `balance_floor` refuses with `account.unread`.

### Mainnet x402 calls

On an admitted protected server, an x402 payment under Allow takes one call
without `approval_nonce`, and that call signs and pays. Under
RequireApproval it takes two calls: call 1 stores the pending approval, and
call 2 presents it and pays. The call that pays is the signing call. For the
authenticated tool it also runs the SEP-10 exchange. Each authorization the
signing call mints lasts at most 120 seconds.

Under its `business_id`, the signing call records the attempt as `sending` before the
signature and its exposure before the signed re-simulation.

On the signing call, a failed exposure write leaves the signed request in the wallet.
The wallet tries to record `not_sent` and reports `response_processing` in the withheld row.
After exposure a failure normally leaves `sent_outcome_unknown`.
The wallet must confirm `payload_released` before returning a signature.
If that write fails, the wallet withholds the signature, reports `release_record` and keeps the debit, spent authorization and any used approval.
The record reads `sent_outcome_unknown` if the fallback write succeeds, `payload_released` if the release committed despite the error, or `sending` if neither write committed.
Once both endpoints report a ledger past the signature expiration ledger, recovery can move an exposed `sending` record through `sent_outcome_unknown` to `expired` in one commit.

Call 1 omits `approval_nonce`. It runs build and halt admission, write authority checks, the
requirements, `chain_id`, and, for the authenticated tool,
`home_domain` validation. It then loads the enrolled signer, checks `address`,
computes the payment digest, and evaluates local policy. A matching
`minimum_reserve` or `balance_floor` reads the enrolled payer first, and a
breach refuses before approval is stored. Under Allow, call 1 is
the signing call: it checks startup freshness and pays without an approval.
Under RequireApproval, the pending approval is stored. That call reads
enrollment and local policy state. It checks W eligibility with `getNetwork`,
sends no simulation or SEP-10 request, and performs no signing.

Under RequireApproval, call 1 returns `data.approval` without a payment payload. Its fields are
`approval_nonce`, `profile`, `chain_id`, `expires_at_unix_ms`, `reason`,
`endpoint_host`, `signer`, `summary`, and `instructions`. `summary` contains
`payTo`, `amount`, and `asset`. The operator approves x402 payments like every other
payment. On standard testnet that is `stellar-agent approve --id <nonce> --profile <name>`,
the local inbox, or the remote inbox. A protected profile uses the local browser or inbox. On a
protected profile, remote approval runs only at the signed approval origin. Without one, `approve serve
--remote` refuses there with
`approval.presence_remote_unsupported`. For an
x402 payment, `stellar-agent approve` shows the payee, amount, and asset, and a
`Home domain:` line that reads `none` for the plain tool. The
authenticated approval subject binds the payment intent digest and home domain.
Changing the home domain requires a matching approval.

The signing call is call 1 under Allow, and under RequireApproval it is call 2,
which repeats the request with `approval_nonce`. It rechecks startup
freshness, then verifies the approval a supplied nonce names and its bound subject. On the
authenticated tool, entry primary identity, W-payee protocol, and shared
operational readiness run on the shared early deadline before the SEP-10
exchange; the authenticated tool then prepares and validates the SEP-10
challenge, consumes its message authorization, and signs and submits the
challenge. The payment build follows: endpoint check, unsigned simulation,
witness, shared operational readiness, pre-mint headroom, intent mint and
pre-sign persistence, post-callback preparation-deadline and `send_by_ms`
recheck, payer signature, post-sign headroom, `before_transmit` audit row,
intent consumption, exposure, and bounded signed re-simulation (rechecking the
unchanged wall-clock `send_by_ms` immediately before the first request and each
busy retry). The tool encodes the payload, rechecks `send_by_ms` before and
after consuming the release authorization and any pending approval (with no
ledger read after exposure), and then returns the payload.

The plain tool's signing call returns `data` with `paymentSignature`, `payer`,
`asset`, `amount`, `payTo`, `network`, and `cross_check`. The authenticated tool
returns the plain fields plus `authorization`, `home_domain`, and
`payto_anchored`. `authorization` contains the Bearer JWT companion.

For the plain tool, authorization, deadline, and margin refusals use
`network.protected_authorization_refused`. Policy denials keep `policy.deny.*` or the balance floor's `account.*` code.
Other payment errors keep their own codes. For the authenticated tool,
authorization, deadline, and margin refusals identify the withheld payment
payload (`network.protected_authorization_refused`). Policy, endpoint identity,
readiness (`network.endpoint_not_ready`), clock (`wallet.clock_error`), and
witness errors keep their codes. Other genuine payment-build failures use
`x402.payment_build_failed`. The tool maps `identity.mainnet_signing_forbidden`
and `identity.protected_authorization_refused` to
`network.mainnet_write_forbidden` and `network.protected_authorization_refused`,
respectively. Its two withholding
messages are as follows; on protected testnet they omit the word `mainnet`:

```text
the mainnet authorization for this SEP-10 authentication was refused; no signed challenge was submitted
the mainnet authorization for this payment was refused; the payment payload was withheld
```

A withheld payment payload does not establish that no signature exists. The
configured RPC can already have received the signed authorization during
re-simulation. A consumed payment intent retains its debit after a later
failure. An intent can be invalidated before it is signed. Once signed, it stays
charged until it is consumed or leaves the spending windows. A signer that
refuses or fails after the claim leaves the spend counted, and an identical
retry waits for the record's expiry.

After `profile enable-mainnet` or `profile sign-policy`, restart the MCP server.
A changed startup binding returns `network.protected_write_refused`:
`enablement or policy changed, restart the server`.

[Mainnet refusal order](troubleshooting.md#mainnet-refusal-order) lists what
has been signed or sent when a mainnet check refuses.

### x402 owner approval

These approval steps apply to protected profiles and standard testnet.
Supply `approval_nonce` when the policy requires approval, on either network.
On standard testnet, a clock reading before approval creation refuses the approval without consuming it.

When the policy requires approval, the tool queues the payment and returns
`data.approval` with the approval nonce. Nothing is signed.
The owner approves with `stellar-agent approve`. The repeated call with `approval_nonce` pays.
Whoever sends that nonce receives the payment, so it belongs to the agent alone.
Queueing reads no signing seed and runs no SEP-10 exchange.

The approval binds the network, asset, payer, payee including its mux id, and amount.
The authenticated tool also binds the home domain.
On a protected profile, a call that reuses a retained business id for a different payment intent, x402 tool or home domain answers `operation.business_id_conflict`.
On a protected profile, reusing a completed payment's id and intent returns the recorded outcome before proof verification.
A proof that fails verification because its terms changed or it expired answers `policy.approval_required` and signs nothing. Final verification follows attestation and payer-key reads,
immediately before the signing primitive, with no intervening I/O or await.

An approval releases at most one signed authorization.
A failed or interrupted call can spend it without returning a payment payload.
On standard testnet a protected spent marker answers `policy.approval_consumed`, including after payload collection or restoration.
Expired markers can be pruned; the protected time floor refuses a restored expired payload with `policy.approval_required`.
On a protected profile, if verification runs, a repeated proof of a completed payment answers `policy.approval_required`. Only a submission receipt or a proof of another operation answers `policy.approval_consumed`.
The authorization expires within 60 ledgers of the paying call's simulation ledger.
The protocol estimates five seconds per ledger.

On a protected profile, Allow without `approval_nonce` pays in one call under policy authority.
A supplied proof must verify, even under Allow.
On standard testnet, Allow pays without owner approval and ignores a supplied `approval_nonce` for valid terms.
Owner approval is required only when the policy requires it.

Before standard testnet dispatch, a call with `approval_nonce` answers `policy.approval_required` for invalid network,
asset, amount, or payee terms, including a W payee on an unsupported protocol.
A later protocol refusal keeps `x402.muxed_contract_protocol_unsupported`.
On standard testnet, without `approval_nonce`, an address mismatch under RequireApproval
answers `policy.approval_required_unsupported`. Nothing is queued or signed.
On a protected profile, an address mismatch refuses with `x402.invalid_payment_required`
before the policy decision.

The CLI labels spent x402 approvals with `payment digest`.
On a protected profile, this hashes the final envelope's base64 text.
On standard testnet, this hashes the XDR vector of signed authorization entries.
Standard testnet spends approval inside the transmit gate before its authorized audit row and signed RPC request.
Protected payments retain consumption in authorization state after releasing the consent payload.

## Machine Payments Protocol

MPP writes require a standard testnet full-wallet server. Status also works on
protected testnet. Toolsets cannot route MPP calls.

| Tool | Required arguments | Result |
|---|---|---|
| `stellar_mpp_charge_prepare` | `profile`, tagged `challenge` | Redacted exact-term preview, authorization ID, process nonce and expiry. Never signs. The challenge needs an `expires` at most six minutes ahead. |
| `stellar_mpp_charge_commit` | `authorization_id`, `nonce`, `expires_at_unix_ms` | One sensitive HTTP/native-MCP credential. Accepts no replacement terms. |
| `stellar_mpp_record_receipt` | `authorization_id`, tagged `receipt` | Host-observation state only, not settlement proof. An audit error with `state_stored` means that the receipt is stored. |
| `stellar_mpp_reconcile_transaction` | `authorization_id`, lowercase 64-hex `transaction_hash` | Verified `settled`/`failed` outcome and ledger. `failed` speaks about the named transaction, not about the charge: the server can still settle the charge with another transaction until the signature expires. An audit error with `state_stored` means that the outcome is stored. |
| `stellar_mpp_authorization_status` | `authorization_id` | Redacted lifecycle, accounting, receipt and ledger axes. |

The `challenge` tag is `transport: "http"` with `www_authenticate`, optional
`selected_challenge_id`, and exact HTTPS context; or `transport: "mcp"` with
native `challenges`, optional selection, and the server/operation/target/params
digest context. The receipt tag is `transport: "http"` with the base64url field
`value`, or `transport: "mcp"` with the native `receipt` object.

Prepare returns `authorization`, `nonce`, and `nonce_expires_at_unix_ms`.
Pass prepare's `nonce_expires_at_unix_ms` as commit's `expires_at_unix_ms`.
Pass `authorization.authorization_id` and `nonce` unchanged.

A commit before the operator approves returns `mpp.approval_invalid` and leaves
the nonce usable. Repeat the commit with it after the approval. Once the nonce
expires, prepare the same challenge again; the approval stands.

Commit is one-shot. After any ambiguous or lost result, use status and
reconciliation; never call commit again or create a fallback payment. The
trusted host, not the wallet, delivers the credential to the exact bound request
over TLS. Treat credentials and receipts as secrets.

## Toolsets

| Tool | Purpose | Gating |
| --- | --- | --- |
| `stellar_toolset_list` | Enumerate installed toolsets and their invocable actions. | Read-only. No `chain_id`. |
| `stellar_toolset_invoke` | Invoke a named action of an installed toolset, routed to a registered tool through capability enforcement. | Destructive dispatcher: on a protected profile, the Noop engine refuses even a read action with `policy.engine_required`. Enabled mainnet setup admits exact payment preparation and commit actions; outer and routed policies apply. |

Arguments:

- `stellar_toolset_list`: none (`{}`).
- `stellar_toolset_invoke`: required `toolset` (string), required `action` (string),
  optional `chain_id` (forwarded to the routed tool, which may require it),
  `args` (a JSON object forwarded to the routed tool).

The toolsets dispatcher enforces a toolset's declared capabilities, read from its
authenticated pin record (an HMAC under an installation key in the platform
keyring, carrying the `TOOLSET.md` digest both resolvers check). Its ungated
routes never reach a signing tool regardless of those declarations; the signing
actions route to the commit tools only behind the first-invoke gate and the
payment policy or rule approval. A toolset narrows what this dispatcher routes, not the
native tools this server registers; the caller chooses the `toolset` argument,
and the operator policy and approvals bound native and routed calls alike. A
record that does not verify refuses with `toolset.pin_unverifiable`.

## Unresolved submissions

The shared submission recorder writes a receipt before sending a transaction. A recorded submission
whose outcome never comes back keeps that record, and three codes report one:

| Code | What happened |
| --- | --- |
| `submission.tx_timeout` | The submission ended without a confirmed outcome: the deadline passed, the endpoint reported an unexpected status, or a transport failure struck during or after the send. On a mainnet profile it also reports a refusal the primary endpoint reported, and a failure the primary reported that the oracle at the signed oracle host did not confirm for the same transaction hash. Protected testnet follows the same rule. The transaction may still apply. Settle it by transaction hash. |
| `submission.tx_already_submitted` | An unresolved mainnet owner already holds this source and sequence, or an ordinary pending receipt or spending-window record refuses replay. Mainnet pair admission refuses before signing. A signed simulation can precede a testnet refusal. |
| `submission.hash_mismatch` | The endpoint reported a hash that does not describe the transaction that was sent. |

All three carry `error.details`:

```json
{
  "tx_hash": "<64 lowercase hex>",
  "envelope_hash": "<64 lowercase hex>",   // optional; see below
  "timeout_seconds": 30,
  "recovery": {
    "result": "NeedsEvidence",
    "reason": "RecoveryRequired",
    "next_action": "TargetedStatus",
    "earliest_retry_ms": 1767225606000
  },
  "outcome": "unknown",
  "reconcile_with": "stellar_transaction_status"
}
```

`timeout_seconds` appears on `submission.tx_timeout` only, and
`server_tx_hash` on `submission.hash_mismatch` only. `recovery` appears on all
three. A finite envelope bound supplies `earliest_retry_ms`, six seconds after
maxTime in Unix milliseconds; otherwise `retry_time_unavailable` names
`MissingBound` or `Overflow` in its place.

**What to do.** Call `stellar_transaction_status` with `details.tx_hash`. Never
re-simulate, rebuild or resubmit the payment: the transaction may still apply,
and the sequence it consumes may already be spent by it. On standard testnet, a
second submission at that sequence is refused with `submission.tx_already_submitted`
while the first one's receipt remains pending. On mainnet, any unresolved owner
(receipt or claimed authorization without checked release evidence) refuses
before signing with `submission.tx_already_submitted`, carrying only the
blocking owner's `details.tx_hash`, omitting `envelope_hash` and
`earliest_retry_ms`, and setting `retry_time_unavailable: "MissingBound"`. A
different fee does not get around it. No recovery path sends a transaction again.

`stellar_transaction_status` reports chain evidence and repairs the wallet's records.
For an ordinary testnet record, it reports the endpoint's answer. Only a standard testnet profile records a reported success.
On mainnet every wallet-owned subject uses checked evidence or reports `UNKNOWN`; only an unrecorded hash uses the primary answer.
Protected testnet settlement and paired recovery require a currently protected profile and fresh write evidence.
A single endpoint's reported failure or absence alone releases no possible spending.
For endpoint reports without a checked recovery decision:

- On testnet, `SUCCESS`: the endpoint reports that the payment went through. Report it as
  done. A time-bounded spend keeps counting against the window through the
  transaction's accounting horizon. A classic envelope built on standard testnet
  carries no time bound, so the hold of a commit on standard testnet that reserved spending stays open,
  with `record.reservation_open: true`, until the operator clears it with both
  acknowledgement flags. A commit that reserved nothing answers
  `record.reservation_open: false`. No submitted row is written, and the
  pending row stays open.
- On testnet, `FAILED`: the endpoint reports that the transaction applied and failed. The
  record keeps its status, the reservation keeps counting through its
  accounting horizon, and no failed row is written. Without a time bound, an unlinked window entry
  counts until the operator clears it with both acknowledgement flags.
- On testnet, `NOT_FOUND` with `record.status: "pending"`: nothing is established. The
  transaction can still apply. Wait and call again.
- On a mainnet profile, an authenticated classic attempt reports cached recovery
  evidence or `UNKNOWN` as `chain_status` and sends no additional transaction
  lookup. A first automatic recovery run waits until six seconds past a finite,
  representable maxTime expiry. Otherwise it waits until `send_by_ms`.
  Recovery treats zero, `u64::MAX` and an overflowing expiry as untimed.
  Untimed attempts use hash-pair inclusion checks and cannot establish non-inclusion. A decision needs identical
  answers from the primary endpoint and the oracle, and the profile's audit
  writer. Checked success projects a `success` receipt; checked failure projects `failed`.
  Checked non-inclusion projects `ambiguous` with `accounting.released_on_evidence`.
  These decisions govern accounting and audit obligations.
  A wallet-owned mainnet record without a checked decision returns `UNKNOWN`
  with no primary lookup. Only an unrecorded hash uses the primary lookup. The
  legacy reconciliation pass keeps unexpired mainnet reservations pending
  without a chain request.
- `record.status: "ambiguous"` with `record.release_code:
  "submission.accounting_expired"`: the accounting horizon has passed. The
  horizon starts with the later of the recorded execution bound and first local
  success observation. Add the longer of the admitted and stored windows,
  then retain any longer recorded accounting horizon. A queried window can
  lengthen counting only while the exposure remains open. Once every affected
  stored horizon has passed, accounting expiry removes the exposure from all
  windows; `total_budget` stays charged. The reservation has
  ended with the outcome unknown, and no failed row is written. Its
  `submission_accounting_expired` audit event carries the authenticated
  decision identifier. Accounting expiry grants no retry of an unknown operation.
  Continue recovery or use an eligible operator clear. New operations still
  face retained total-budget charges.
- On testnet, `NOT_FOUND` with `record.status: "ambiguous"` and no `release_code`: the
  endpoint can no longer answer for it at all. A time-bounded reservation
  still ends at its accounting horizon. Once its execution bound has passed,
  an eligible receipt clears with
  `stellar-agent tx receipt clear <ENVELOPE_HASH> --acknowledge`, and the
  bounded spend stays charged through the horizon. An untimed hold clears with
  `--acknowledge --acknowledge-unbounded`.
- On testnet, a validation error for the envelope at the send, such as
  `submission.tx_malformed`, records no failure. The record stays
  `pending`. The reservation keeps counting through its accounting horizon,
  or, for unlinked entries without a time bound, until the operator clears it with both
  acknowledgement flags. The wallet never sends those bytes again.
- No `record` and a `reservation` with `operator_required: true`: the receipt
  is missing and the endpoint can no longer answer for the transaction. A
  time-bounded reservation still ends at its accounting horizon. Once its
  execution bound has passed, `tx receipt clear --acknowledge` clears the
  receipt while the endpoint still reports `NOT_FOUND` below its retention
  floor. For mainnet and protected testnet exposures, the clear requires verified
  enablement and asks the bound oracle, which can refuse it. The
  bounded spend stays charged through the horizon. An untimed hold clears
  with `--acknowledge --acknowledge-unbounded`.
- Unlinked untimed exposure has no accounting horizon. Checked recovery cannot prove its non-inclusion.
  Its window entries stay counted, on every network and whatever the endpoint reports, until checked recovery
  proves inclusion or the operator clears the receipt with `stellar-agent tx receipt clear <ENVELOPE_HASH> --acknowledge
  --acknowledge-unbounded`. After checked inclusion, confirmed debit or fee records age out of their recorded windows.
  Classified bound signed-intent window legs keep counting through witnessed ledger expiry plus their admitted window. Longer queried windows can extend that horizon. Timelock schedules also require a terminal witness.
  Intents without an authenticated purpose or execution bound never close and count indefinitely. `--acknowledge` records the operator's decision; clearing
  establishes no chain outcome.

Checked recovery keeps the operation record with its agreed decision.
Receipt repair projects `success` or `failed` for inclusion.
Non-inclusion projects `ambiguous` with `accounting.released_on_evidence`.
An existing `cleared_by_operator` receipt keeps that status with no ledger.
Success confirms window entries and keeps total-budget debits.
Failure retains the charged fee only in exposed `native`-bucket period-cap entries.
Other exposed value amounts, including `unlisted:native`, become zero.
Confirmed rate-limit call counts remain. Failure releases the attempt's total debits. Non-inclusion releases window entries and
the attempt's total debits. Expired window entries stay expired.
Any pending value-action row stays owed, and spent approval stays spent.
A live canonical operation can defer approval consumption for a successor.
An eligible operator clear instead cancels the unknown operation with the
records described in [receipt clear](cli-reference.md#tx-receipt-clear-envelope_hash---acknowledge-flags).

When accounting delivery cannot read the retained audit history, the status
call still answers; it logs the refusal, and the obligation stays owed.

Every submitting tool reports these codes, `stellar_dex_trade` and the two
vault tools included.

`details.envelope_hash` names the submission record and is present where the reporting tool holds signed bytes matching `details.tx_hash`; sequence conflicts omit it. DeFi submission errors carry both hashes, and `stellar_transaction_status` also reports `record.envelope_hash`.

Read `record.status` and `record.release_code`, not `record.reservation_open`.
An action the policy engine sized no value for takes no reservation at all, so
`reservation_open` is `false` for it from the start and says nothing about
whether the submission settled.

`submission.record_unavailable` before submission means the wallet could not
record the send or anchor its pending audit row. A signed simulation can precede
the refusal. Before retrying, check operation or receipt status, or signature
expiry if neither status exists.
An anchor failure carries `audit.tip_anchor_unavailable` in the message.
The same code can report a receipt or spending-window failure during recovery
of an existing submission. After the operator repairs that failure, call
`stellar_transaction_status` again; do not rebuild or resubmit the transaction.
Retry submission only when the failure precedes exposure and every send.

`policy.approval_consumed` means the approval you presented was already spent on
a submission. Check that transaction's status before asking for the action
again. On a protected profile it also answers a proof of another operation, such as a
call under another `business_id`; present the approval under the
`business_id` of the call that prepared it.

## Resources

The server exposes two kinds of MCP resources; none contains a secret.

- `mcp-resource://profiles/<name>`: non-secret profile metadata (chain id, the RPC
  endpoint as scheme, host, and port, network passphrase, `mcp_disabled`,
  `halted` and `halted_at` from the halt marker, and the cross-check threshold
  in stroops).
- `mcp-resource://accounts/<G>`: public account directory entry for the enrolled
  signer account of the served profile. An M address of that account reads too.
  Any other account returns `resource_not_found`, and a profile without an
  enrolled signer lists none.

## Retained smart-account charges

A bounded invocation charge closes when a later policy check or admission witnesses both profile endpoints above every authorization and envelope bound.

The intent view reports the accounting horizon, retention boundary, operation purpose, and schedule terminal state without changing state.

`accounting_horizon` is `open` for executable or unclassified authority. Otherwise it is the admitted accounting horizon in milliseconds. `retained_until_ms` is the separate inclusive retention boundary.

An unavailable observation leaves retained charges unchanged while the policy check continues. Read-only tools and preparation requests do not acquire charge closure witnesses. The preparation of an MPP charge does, before its policy check.

Reset refuses while an intent remains open or retained. A closed and pruned intent does not block reset.

An open intent without an authenticated purpose permanently blocks reset for this profile. Continue with a new profile.

When an intent is open and the profile stores no `secondary_rpc_url`, the intent view reports that retained intents cannot close and asks for one.

When an intent is open and the stored endpoint configuration cannot load, the intent view reports that only stored endpoints that load close retained intents.

### Mainnet receipt finality and sequence ownership

For `pay`, `claim`, `trustline` and sponsored `accounts create`, including their direct MCP commits and toolset payment commits, a primary SUCCESS is an observation. CLI exit 0 and MCP `ok:true`, transaction hash and ledger retain their transport meaning. The receipt stays Pending without a final ledger and the operation remains outcome unknown until checked paired evidence establishes the outcome. Preparation alone neither signs nor submits.

A new operation at an unresolved source and sequence refuses before signing with `submission.tx_already_submitted`. `error.details.tx_hash` names the blocking transaction, including an owner whose receipt was never written. The refusal supplies no losing envelope hash, retry hint or execution bound. Inspect that blocking hash with `stellar-agent tx status <HASH>` or `stellar_transaction_status`. Another source or sequence remains eligible under existing authorization and budget checks.

Status reports `UNKNOWN` for every wallet-owned mainnet subject without a checked decision, even without enablement or retained attempts. Recovery still requires verified enablement, its existing due time and matching paired evidence. Missing authenticated history retains the hold and requires recovery of that evidence. Operator clear permanently cancels its business operation; checked recovery of its unknown exposure remains available without permitting retry under that business ID. Neither clear nor accounting expiry proves sequence release. A sequence-only release creates no outcome or refund. Standard-testnet behavior and feature-off mainnet refusal are unchanged.
