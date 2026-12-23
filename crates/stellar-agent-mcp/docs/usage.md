# stellar-agent-mcp: tool documentation

See [Mainnet configurations and scope](../../../docs/getting-started.md#mainnet-configurations-and-scope)
for build configuration, admitted operations, and exclusions.

> **Note:** This document covers the core payment and account-management flows
> only. The server exposes many additional tools (SEP-43, SEP-53, x402, toolsets,
> DeFi, and others). For the full and authoritative list of tools and their
> schemas, send a `tools/list` request to the running server or consult the
> live tool `instructions` returned in the `initialize` response.

Startup checks the selected profile's keyring scope after reconciling its name.
A conflict on a protected profile (mainnet or protected testnet) exits with
`profile.key_scope_conflict` on stderr. Standard testnet logs a warning and
starts. Unreadable siblings warn on every chain and are skipped. `profile show`
displays a conflicting document for diagnosis.
Stop the MCP server before `profile reset-window-state`: it holds the profile's
audit writer, and the reset refuses while that writer is held.

## Classic mainnet authorization

A feature-enabled server admits `stellar_pay_commit`, `stellar_claim_commit`,
`stellar_create_account_commit`, and `stellar_trustline_commit` after setup.
Both prepare and commit policy names need matching rules. Under Allow, a
mainnet commit signs without an approval. Under RequireApproval, it needs a
verified approval. On mainnet a commit evaluates both its own name and its
preparation's name, and the stricter decision governs.
On testnet the commit's own rule alone decides, so a commit rule needs its own
`decision = "require_approval"` to require an approval.
On mainnet a pending approval uses the shorter lifetime from the two evaluations. Allow
contributes 600 seconds; RequireApproval supplies its configured lifetime.
Authorization defaults to 120 seconds and cannot outlive the governing
decision.

Paired preparation refuses an undecodable envelope with `simulation.divergence`.
A denied rule retains `policy.deny.*`; an unknown decision uses
`policy.unexpected_decision`. None of these refusals persists an approval.
On mainnet, each commit evaluates both names before attestation validation. A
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

Both builds verify protected policies and installation records.
For an enabled protected testnet profile, both builds also check the stored
network settings and verify the enrolled signer at startup.
On mainnet, only builds with `mainnet-write` perform these extra checks.
If a required check fails, the server does not start.

On mainnet, the server returns `network.mainnet_write_forbidden` for unsupported
writes or missing requirements. These include the V1 engine, verified policy,
enablement, checked profile and profiles directory. A stored
or merged `oracle_provider_url` that is absent or names another host than the
signed `[mainnet].oracle_host` fails enablement. Startup then aborts with
`profile.mainnet_enablement_invalid`, naming `on_disk_oracle_host` or
`merged_oracle_host`. Admission also refuses a context profile without
`oracle_provider_url` with `profile.mainnet_oracle_required`, before signing.
The server uses the endpoints it loaded at startup.
Before a mainnet commit or settlement, it checks the policy and enablement again.
Changing the stored RPC or oracle host makes that check fail with
`network.mainnet_write_forbidden`.
Without mainnet enablement, the server skips settlement.
For a wallet-owned mainnet transaction, status returns the verified result
or `UNKNOWN`. Only an unrecorded hash uses the primary endpoint directly.

After `profile enable-mainnet` or `profile sign-policy`, restart the MCP server.
Freshness compares current policy and enablement facts without advancing the pin.
A changed binding reports `network.mainnet_write_forbidden` with
`enablement or policy changed, restart the server`. Missing startup authority
instead names the missing prerequisite.

Preparation and commit use the smaller signed/profile fee cap, or the one
available value. A higher profile cap warns. The enabled-policy minimum
requires the signed cap. The resolver independently reevaluates effective fees
and thresholds. An admitted mainnet prepare probes endpoint identity before
action reads, as does commit before consuming its nonce.

In builds without `mainnet-write`, the four classic prepares, their commits, and
both x402 payment tools refuse a mainnet profile at entry with
`network.mainnet_write_forbidden`, before endpoint requests, key access, or
state writes. Protected testnet writes currently refuse with `profile.protected_writes_unavailable`.
Behind the write latch, both x402 payment tools use the retained mainnet payment flow on protected testnet in either build.
On standard testnet and on mainnet with `mainnet-write`, each classic prepare,
each classic commit (both supplied-envelope and canonical routes), and both x402
payment tools run the shared operational readiness check (healthy status and
latest ledger closed within 60 seconds of the host clock) before operating reads,
SEP-10/window admission, or signing, and classic commits and x402 re-check
readiness before signing. A failed check refuses with
`network.endpoint_not_ready` (or `wallet.clock_error` when the host clock cannot
be read). The prepare result carries the observed ledger as `operational`:
`{latest_ledger, close_time_unix, close_lag_seconds}`.

Endpoint refusals preserve `network.endpoint_network_mismatch`,
`network.endpoint_identity_unavailable`, `network.unsupported_protocol_version`,
`network.endpoint_not_ready`, and `network.rpc_credential_refused`.
`network.envelope_signed_for_mainnet` means a signature fails under the endpoint network but verifies under mainnet.

Missing, invalid, expired, or unverifiable approvals use `policy.approval_required`.
A live rejection uses `policy.approval_rejected`. On testnet a live consumed
approval or an approval held by a submission receipt uses
`policy.approval_consumed`, and expired tombstones use `policy.approval_required`.

On mainnet a commit verifies the presented attestation against the wallet's
durable approval record, never against the approval inbox. A revoked approval
returns `approval.revoked`. A verified approval whose queued consent has no
delivered evidence returns `approval.consent_undelivered`. A submission receipt
or a proof of another operation answers `policy.approval_consumed`. A repeated
proof of a completed payment answers `policy.approval_required`.
Authorization consumption followed by a pre-send recording failure consumes
the durable approval record and ends the operation unsent. A retry under the
same `business_id` returns that stored outcome; a retry under another
`business_id` refuses with `policy.approval_required`.

Ordinary signing and submission refuse mainnet. Authorized entry points check
sealed authority independently. Durable consumption precedes sending.
Checked Mainnet and protected-Testnet library submission share one workflow.
Public protected-Testnet writes remain latched.
In library submission on either chain, a primary failure counts only when the oracle at the signed oracle host confirms it; every negative outcome retains exposure.
Classic MCP authorization refusal renders
`the mainnet write was refused before submission; nothing was sent`.
Classic MCP uses this message at both signing and submission boundaries.
A signer may run before its result is rejected. An envelope may already carry
a signature.

Report authorization refusal to the operator. Fresh preparation and fresh
approval are required for a retry; do not switch networks. The operator reads
`path` and `precondition` in the warn-level `mainnet authorization refused` log.
A submission timeout has an unknown outcome and requires transaction reconciliation.

## stellar_balances

Fetches the native XLM balance and trustlines for a Stellar account.

**Arguments:**
- `chain_id` (string, required): CAIP-2 chain identifier. Accepted values: `stellar:testnet`, `stellar:mainnet`.
- `account_id` (string, required): Stellar G-strkey, or M-strkey whose G base account is read; the response echoes the address as given.

- `assets` (array, optional): Non-native trustlines to include. Each element is `{ "code": "USDC", "issuer": "GA5Z..." }`. Returns the native XLM balance plus any trustlines listed in the optional `assets` argument. Up to 100 raw entries may be queried per call, including repeats; assets the account does not currently trust are omitted from the returned `balances` list.

**Returns:** JSON envelope identical to `stellar-agent balances --account <G_OR_M>`.
The 100-entry cap counts duplicates. Invalid accounts, excess entries, and invalid assets return protocol `invalid_params` after admission.
Policy Deny can refuse a read; RequireApproval proceeds without publishing an approval.
Fetch failures return tool-error envelopes.
Account reads accept each requested ledger key at most once. Native trustline entries, substituted accounts or assets, and unrequested, duplicate, or conflicting entries return `network.rpc_response_malformed`.
In each `balances` entry, `asset.asset_type` is `native`, `credit_alphanum4`,
or `credit_alphanum12`. Credit assets carry `asset.code` and `asset.issuer`;
native XLM omits both. Codes of 1 to 4 characters use `credit_alphanum4`;
codes of 5 to 12 characters use `credit_alphanum12`.

**Annotations:** `readOnlyHint=true`, `destructiveHint=false`.

## stellar_friendbot

Funds a testnet account via the Stellar Friendbot HTTP endpoint.

**Arguments:**
- `chain_id` (string, required): CAIP-2 chain identifier. Only `stellar:testnet` is accepted. A testnet profile with mainnet-equivalent protections returns `profile.protected_writes_unavailable`. On mainnet the dispatch gate answers first: the Noop engine returns `policy.engine_required`, and a V1 engine denial returns its `policy.deny.*` code. A call the policy lets through without `friendbot_url` returns `invalid_params`, because mainnet has no default Friendbot URL. Only a call with an explicit, allow-listed `friendbot_url` reaches the inner guard, `network.friendbot_mainnet_forbidden`.
- `account_id` (string, required): Stellar G-strkey to fund (ed25519 public key, 56 chars).
- `friendbot_url` (string, optional): Override Friendbot endpoint URL. When supplied, must be in the production allow-list (friendbot.stellar.org or friendbot-futurenet.stellar.org over HTTPS). Defaults to `https://friendbot.stellar.org` for testnet.

**Returns:** JSON envelope identical to `stellar-agent friendbot --account <G>`.

**Annotations:** `readOnlyHint=false`, `destructiveHint=true`.

**Security note:** This tool has no unchecked URL escape. Every supplied `friendbot_url` is validated against the allow-list unconditionally.

## stellar_create_account

Simulate step: builds a CreateAccount transaction envelope and mints a single-use nonce. A commit by envelope passes `envelope_xdr`, `nonce`, and `expires_at_unix_ms` unmodified to `stellar_create_account_commit`. A commit of a stored mainnet operation leaves them out.

**Arguments:**
- `chain_id` (string, required): CAIP-2 chain identifier.
- `source` (string, required): G-strkey of the funding account.
- `destination` (string, required): G-strkey of the new account to create.
- `starting_balance` (string, required): Amount with unit suffix, at least two base reserves (`"1 XLM"`). A smaller amount refuses with `validation.starting_balance_below_reserve` before any request.
- `fee` (string, optional): Classic fee per operation: `<stroops>`, `auto`, or `auto:pNN`.
- `business_id` (string, required on `stellar:mainnet`): 1 to 64 printable ASCII characters without a space, naming this value operation. A mainnet retry with the same id returns the stored operation. On another chain a supplied id is validated and echoed.

**Returns:** `{envelope_xdr, nonce, expires_at_unix_ms, simulation, operational}`.

**Annotations:** `readOnlyHint=false`, `destructiveHint=false`.

**Fee cap:** The resolved per-operation fee is checked against the effective signed/profile
`classic_max_fee_per_op_stroops`. A fee above the cap returns
`fees.percentile_exceeds_cap`; the message names an auto-selected fee and its
percentile, an explicit `fee` argument, the profile's
`classic_fee_per_op_stroops`, or the built-in default. A mainnet action without an effective cap returns
`validation.mainnet_fee_cap_required`.

## stellar_create_account_commit

Commit step: checks policy and fee cap, rebuilds and compares the envelope, obtains the witness, checks the signer, verifies the nonce, signs via the profile keyring, and submits the transaction. A mainnet commit of an intent stored under `business_id` needs no `nonce`, `expires_at_unix_ms` or `envelope_xdr`: it rebuilds the envelope from that intent with a fresh sequence and deadline at the fee per operation of the prepared envelope, and verifies no nonce. A retained operation answers before the nonce check. The rebuild compares the sequence number, not the free balance. Configured mainnet writes require a feature-enabled build and per-action authorization. Before the nonce is burned, the tool establishes which network the RPC endpoint actually serves and refuses a mismatch, so a wrongly-configured endpoint does not consume the nonce. A refusal of the witness, the submission record or the first enrollment check leaves the nonce usable too. The second enrollment read, the authorization and the signature follow the consumption, so a refusal there leaves it spent. The submit layer then verifies every signature on the envelope against the network the endpoint reported.

**Arguments:**
- `chain_id` (string, required): CAIP-2 chain identifier.
- `source` (string, required): G-strkey of the funding account. A source that differs from the presented envelope returns `simulation.divergence` before any request.
- `destination` (string, required): G-strkey of the new account.
- `starting_balance` (string, required): Amount with unit suffix (same as simulate).
- `business_id` (string, required on `stellar:mainnet`): The business id the simulate step named. Another id refuses with `operation.business_id_mismatch`. A compacted stored intent replays only for a call with its envelope and terms, without a nonce; any other call refuses with `operation.business_id_conflict`. An operation that stores an envelope needs all three fields: changed terms refuse with `simulation.divergence`, another envelope with `operation.business_id_conflict`. Check `stellar_transaction_status` before using a new id.
- `nonce` (string): Base64 nonce from the simulate step. Required except on a mainnet commit of an intent stored under `business_id`.
- `expires_at_unix_ms` (number): Expiry from the simulate step. Required as `nonce` is.
- `envelope_xdr` (string): Base64 envelope from the simulate step. Required as `nonce` is.
- `approval_nonce` (string, optional): Approval nonce from the simulate step's `approval` block. Required, with `approval_attestation`, when the simulate step reported that approval is required.
- `approval_attestation` (string, optional): URL-safe base64 attestation that `stellar-agent approve` writes after the operator confirms.

**Returns:** `{tx_hash, ledger, cross_check}` on success.

**Annotations:** `readOnlyHint=false`, `destructiveHint=true`.

**Submission record:** Before the transaction is sent, the wallet records it as submitted with an unknown outcome: a submission receipt, a spending-window reservation under a policy with a stateful criterion, and a `value_action_pending` audit row. On standard testnet, success is recorded as a report and an endpoint answer alone releases no reservation. On mainnet, a primary-only success answer is an observation: the receipt stays `pending` without a final ledger and the operation stays `sent_outcome_unknown` until checked recovery establishes the outcome, and an unresolved source and sequence refuses before signing with `submission.tx_already_submitted` carrying only the blocking owner's `error.details.tx_hash`. A submission that ends without a confirmed outcome keeps the record and returns `submission.tx_timeout`. On that code the outcome is unknown: pass `error.details.tx_hash` to `stellar_transaction_status`, and never resubmit. See "Unresolved submissions" below.

**Fee cap:** Before signing, the presented envelope's per-operation fee is
checked against the effective signed/profile `classic_max_fee_per_op_stroops`. A fee above the
cap returns `fees.percentile_exceeds_cap` with a message naming the envelope's
fee. Prepare the transaction again with a fee within the cap. If an operation
record stores the envelope, first let the record's window end, then prepare under
a new `business_id`. A mainnet action without an effective cap returns
`validation.mainnet_fee_cap_required`.

**Error codes:** `nonce.expired`, `nonce.replayed`, `simulation.divergence`,
`fees.percentile_exceeds_cap`, `validation.mainnet_fee_cap_required`,
`network.witness_unavailable`, `policy.engine_required`, `policy.approval_required`,
`policy.approval_rejected`, `policy.approval_consumed`,
`network.endpoint_network_mismatch`, `network.endpoint_identity_unavailable`,
`network.rpc_credential_refused`, `auth.keyring_not_found`,
`network.envelope_signed_for_mainnet`, `network.envelope_signature_unverifiable`,
`network.envelope_unsigned`, `submission.tx_timeout`, `submission.tx_already_submitted`,
`submission.hash_mismatch`, `submission.record_unavailable`.

**Approval outcomes:** `policy.approval_required` means no valid approval was presented: retry the commit with `approval_nonce` and `approval_attestation` once the operator approves. `policy.approval_rejected` means the operator declined: stop retrying.

`cross_check` reports `passed` with `provider` and `ledger`, `skipped` with a
reason, or `not_required` with reason `below_threshold`.

## stellar_pay

A simulation checks SEP-29, builds or reuses a Payment envelope for XLM or an issued asset and mints a single-use nonce. Pass `envelope_xdr`, `nonce`, and `expires_at_unix_ms` unmodified to `stellar_pay_commit`.

**Arguments:**
- `chain_id` (string, required): CAIP-2 chain identifier.
- `source` (string, required): G-strkey of the source (funding) account.
- `destination` (string, required): G-strkey or M-strkey of the recipient account.
- `amount` (string, optional): Amount with unit suffix, e.g. `"10 XLM"`. Mutually exclusive with
  `amount_in_stroops`.
- `amount_in_stroops` (string, optional): Raw positive stroop integer as a decimal string, e.g. `"10000000"`. Mutually exclusive with `amount`.
- `asset` (string, required): `"native"` / `"XLM"` or `"CODE:G…ISSUER"`.
- `memo_text` (string, optional): UTF-8 text memo (≤ 28 bytes). Mutually exclusive.
- `memo_id` (number, optional): Integer memo (u64). Mutually exclusive.
- `memo_hash_hex` (string, optional): 32-byte hash memo as 64 hex chars. Mutually exclusive.
- `memo_return_hex` (string, optional): 32-byte return memo as 64 hex chars. Mutually exclusive.
- `fee` (string, optional): Classic fee per operation: `<stroops>`, `auto`, or `auto:pNN`.
- `business_id` (string, required on `stellar:mainnet`): 1 to 64 printable ASCII characters without a space, naming this value operation. A matching mainnet retry returns status or resumes with the stored fee for cap, policy and balance checks. The current bid supplies the selection label. Standard testnet validates and echoes a supplied id.

A simulation returns `{envelope_xdr, nonce, expires_at_unix_ms, simulation, operational}`. A replay returns the stored operation and its status.

A C contract or W muxed contract `destination` refuses with `validation.contract_payment_unavailable`
("Contract payments are not available on this payment surface."), or with
`validation.contract_payment_memo_unsupported` when any memo argument is set,
before any request, approval, or nonce. `stellar_pay_commit` applies the same
refusal, and a commit envelope holding one `transfer(Account, Contract, I128)`
invocation refuses first. Without a valid `asset` its code is
`validation.contract_payment_invalid`. Otherwise it is
`validation.contract_payment_memo_unsupported` when the envelope carries a
memo, `validation.contract_payment_unavailable` once proven for `asset`, and
`validation.contract_payment_invalid` when not proven. On mainnet both steps check admission
and freshness before parsing the asset and amount or checking the contract.
Without `mainnet-write`, both refuse mainnet at entry with
`network.mainnet_write_forbidden`.

**Annotations:** `readOnlyHint=false`, `destructiveHint=false`.

**SEP-29:** If the destination's `config.memo_required` data entry is set to `"1"` and no memo is provided, returns `validation.memo_required`.

**Memo binding:** A version 2 policy's `memo_binding` criterion can require an exact memo kind and value for a destination and its muxed addresses. This tool evaluates the parsed memo argument, and the commit evaluates the memo encoded in the envelope. A missing or different memo refuses `policy.deny.memo_binding_mismatch`.

**Fee cap:** The resolved per-operation fee is checked against the effective signed/profile
`classic_max_fee_per_op_stroops`. A fee above the cap returns
`fees.percentile_exceeds_cap`; the message names an auto-selected fee and its
percentile, an explicit `fee` argument, the profile's
`classic_fee_per_op_stroops`, the built-in default, or the retained envelope. A mainnet action without an effective cap returns
`validation.mainnet_fee_cap_required`.

## stellar_pay_commit

Commit step: checks the retained transaction, signs via the profile keyring, and submits it. A direct mainnet commit with a stored intent needs no preparation nonce, expiry or envelope. A canonical toolset continuation rebuilds with a fresh sequence and bounded deadline at the stored prepared fee, keeping the original envelope, nonce and expiry as proof. Exact-envelope commits retain byte equality. Configured mainnet writes require a feature-enabled build and per-action authorization. Before the nonce is burned, the tool establishes which network the RPC endpoint actually serves and refuses a mismatch. The submit layer verifies every signature against that network.

Mainnet checks the chain before lookup or RPC even with a missing or invalid business id, and verifies enrollment before spending a nonce.
Empty memo text counts as absent for SEP-29.
After compaction the original envelope can supply an explicit fee, but a policy or cap change can still prevent a match.
A compacted payment returning `operation.business_id_conflict` may already have paid. Check `stellar_transaction_status` with the original `business_id` before using a new one.
A retry of an older envelope record with different payment arguments returns `simulation.divergence`.

Canonical commits obtain one witness over the final rebuilt envelope, and exact-envelope commits over the presented one. A direct commit by `business_id` has no nonce. For the others, a refusal of the witness, the endpoint, the submission record, the first enrollment check, or the final cap, margin or grant leaves the nonce usable, and every refusal after the consumption leaves it spent, even if nothing is signed. The consumption precedes the second enrollment read, the authorization and the signature.

**Arguments:**
- `chain_id` (string, required): CAIP-2 chain identifier.
- `source` (string, required): G-strkey of the source account.
- `destination` (string, required): G-strkey or M-strkey of the recipient account.
- `amount` (string, optional): Amount with unit suffix (same as simulate). Mutually exclusive with
  `amount_in_stroops`.
- `amount_in_stroops` (string, optional): Raw positive stroop integer as a decimal string (same as
  simulate). Mutually exclusive with `amount`.
- `asset` (string, required): Asset descriptor (same as simulate).
- `memo_text` / `memo_id` / `memo_hash_hex` / `memo_return_hex` (optional, same as simulate).
- `business_id` (string, required on `stellar:mainnet`): The business id the simulate step named. Another id refuses with `operation.business_id_mismatch`.
- `nonce` (string): Required except for a direct Mainnet canonical commit under `business_id`; a canonical toolset continuation authenticates the original preparation nonce.
- `expires_at_unix_ms` (number): Required with `nonce` and retains the original preparation expiry on a canonical toolset continuation.
- `envelope_xdr` (string): Required with `nonce`; on a canonical toolset continuation it is the original preparation envelope authenticated as proof, while the rebuilt envelope is signed.
- `approval_nonce` (string, optional): Approval nonce from the simulate step's `approval` block. Required, with `approval_attestation`, when the simulate step reported that approval is required.
- `approval_attestation` (string, optional): URL-safe base64 attestation that `stellar-agent approve` writes after the operator confirms.

**Returns:** `{tx_hash, ledger, cross_check, destination}` on success, plus `business_id` when the call names one. `destination` is the complete G or M address the sent envelope pays.

**Annotations:** `readOnlyHint=false`, `destructiveHint=true`.

**Submission record:** Before the transaction is sent, the wallet records it as submitted with an unknown outcome: a submission receipt, a spending-window reservation under a policy with a stateful criterion, and a `value_action_pending` audit row. On standard testnet, success is recorded as a report and an endpoint answer alone releases no reservation. On mainnet, a primary-only success answer is an observation: the receipt stays `pending` without a final ledger and the operation stays `sent_outcome_unknown` until checked recovery establishes the outcome, and an unresolved source and sequence refuses before signing with `submission.tx_already_submitted` carrying only the blocking owner's `error.details.tx_hash`. A submission that ends without a confirmed outcome keeps the record and returns `submission.tx_timeout`. On that code the outcome is unknown: pass `error.details.tx_hash` to `stellar_transaction_status`, and never resubmit. See "Unresolved submissions" below.

**Destination read:** Only an absent destination account counts as absent; any
other failed destination read refuses with the read's own code.

**Fee cap:** Before signing, the presented envelope's per-operation fee is
checked against the effective signed/profile `classic_max_fee_per_op_stroops`. A fee above the
cap returns `fees.percentile_exceeds_cap` with a message naming the envelope's
fee. Prepare the transaction again with a fee within the cap. If an operation
record stores the envelope, first let the record's window end, then prepare under
a new `business_id`. A mainnet action without an effective cap returns
`validation.mainnet_fee_cap_required`.

**Error codes:** `nonce.expired`, `nonce.replayed`, `simulation.divergence`,
`fees.percentile_exceeds_cap`, `validation.mainnet_fee_cap_required`,
`network.witness_unavailable`, `network.rpc_divergence`, `validation.memo_required`,
`policy.engine_required`, `policy.approval_required`, `policy.approval_rejected`,
`policy.approval_consumed`, `validation.memo_mutually_exclusive`, `network.endpoint_network_mismatch`,
`network.endpoint_identity_unavailable`, `network.rpc_credential_refused`,
`auth.keyring_not_found`, `network.envelope_signed_for_mainnet`,
`network.envelope_signature_unverifiable`, `network.envelope_unsigned`, `submission.tx_timeout`,
`submission.tx_already_submitted`, `submission.hash_mismatch`, `submission.record_unavailable`.

**Approval outcomes:** `policy.approval_required` means no valid approval was presented: retry the commit with `approval_nonce` and `approval_attestation` once the operator approves. `policy.approval_rejected` means the operator declined: stop retrying.

`cross_check` reports `passed` with `provider` and `ledger`, `skipped` with a
reason, or `not_required` with reason `below_threshold`.

## stellar_claim

Simulate step: fetches the claimable-balance entry, renders a typed preview, selects the fee, checks policy, claimant, predicate, trustline, fee cap and affordability, builds a `ClaimClaimableBalance` envelope, and mints a single-use nonce. Pass `envelope_xdr`, `nonce`, and `expires_at_unix_ms` unmodified to `stellar_claim_commit`.

**Arguments:**
- `chain_id` (string, required): CAIP-2 chain identifier.
- `fee` (optional string) accepts stroops, `auto` or `auto:pNN`. Omitting it uses the profile bid. A resumed claim checks the stored fee.
- `balance_id` (string, required): Claimable-balance id: a `B...` strkey, the canonical 72-hex id, or the bare 64-hex hash.
- `source_account` (string, optional): G-strkey of the claiming account. Defaults to the profile's default MCP signer account.
- `business_id` (string, required on `stellar:mainnet`): 1 to 64 printable ASCII characters without a space, naming this value operation. A mainnet retry with the same id returns the stored operation. On another chain a supplied id is validated and echoed.

**Returns:** `{envelope_xdr, nonce, expires_at_unix_ms, preview, operational}`.

**Annotations:** `readOnlyHint=false`, `destructiveHint=false`.

## stellar_claim_commit

Commit step for `stellar_claim`: checks policy, eligibility and fee cap, rebuilds and compares the envelope, obtains the witness, checks the signer, verifies the nonce, signs via the profile keyring, and submits. A mainnet commit of an intent stored under `business_id` needs no `nonce`, `expires_at_unix_ms` or `envelope_xdr`: it rebuilds the envelope from that intent with a fresh sequence and deadline at the fee per operation of the prepared envelope, and verifies no nonce. Configured mainnet writes require a feature-enabled build and per-action authorization. Carries the same pre-send endpoint-identity probe, signature-binding check and submission record as the other commit tools.

**Arguments:**
- `chain_id` (string, required): CAIP-2 chain identifier.
- `balance_id` is required for a stored intent. A compacted canonical claim returns `operation.business_id_conflict` even if you supply `envelope_xdr`. Check `stellar_transaction_status` with that `business_id` before using a new one.
- `source_account` is optional. For an envelope commit both fields may be omitted. A supplied balance or account that differs from the envelope returns `simulation.divergence`.
- `business_id` (string, required on `stellar:mainnet`): The business id the simulate step named. Another id refuses with `operation.business_id_mismatch`.
- `nonce` (string): Base64 nonce from the simulate step. Required except on a mainnet commit of an intent stored under `business_id`.
- `expires_at_unix_ms` (number): Expiry from the simulate step. Required as `nonce` is.
- `envelope_xdr` (string): Base64 envelope from the simulate step. Required as `nonce` is.
- `approval_nonce` (string, optional): Approval nonce from the simulate step's `approval` block. Required, with `approval_attestation`, when the simulate step reported that approval is required.
- `approval_attestation` (string, optional): URL-safe base64 attestation that `stellar-agent approve` writes after the operator confirms.

**Returns:** `{tx_hash, ledger, cross_check}` on success.

`stellar_claim_commit` witnesses the source account and complete fresh
claimable-balance record and the current issued-asset trustline.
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
Protected-testnet public execution remains unavailable.

The commit obtains its unvalued witness before nonce consumption and signer
loading. `cross_check` reports `passed` with provider and ledger, or `skipped`
with a reason. A witness refusal keeps the nonce usable.

**Annotations:** `readOnlyHint=false`, `destructiveHint=true`.

**Fee cap:** Before signing, the presented envelope's per-operation fee is
checked against the effective signed/profile `classic_max_fee_per_op_stroops`. A fee above the
cap returns `fees.percentile_exceeds_cap` with a message naming the envelope's
fee. Prepare the transaction again with a fee within the cap. If an operation
record stores the envelope, first let the record's window end, then prepare under
a new `business_id`. A mainnet action without an effective cap returns
`validation.mainnet_fee_cap_required`.

**Error codes:** `nonce.expired`, `nonce.replayed`, `simulation.divergence`,
`fees.percentile_exceeds_cap`, `validation.mainnet_fee_cap_required`,
`network.witness_unavailable`, `policy.engine_required`, `policy.approval_required`,
`policy.approval_rejected`, `policy.approval_consumed`,
`network.endpoint_network_mismatch`,
`network.endpoint_identity_unavailable`, `network.rpc_credential_refused`,
`auth.keyring_not_found`, `network.envelope_signed_for_mainnet`,
`network.envelope_signature_unverifiable`, `network.envelope_unsigned`,
`submission.tx_timeout`, `submission.tx_already_submitted`, `submission.hash_mismatch`,
`submission.record_unavailable`.

**Approval outcomes:** `policy.approval_required` means no valid approval was presented: retry the commit with `approval_nonce` and `approval_attestation` once the operator approves. `policy.approval_rejected` means the operator declined: stop retrying.

## stellar_trustline

Simulate step: resolves the asset, fetches the issuer's live flags, checks clawback consent and available XLM for the fee, builds a `ChangeTrust` envelope, and mints a single-use nonce. USDT is refused unconditionally. For an envelope commit, pass `envelope_xdr`, `nonce`, and `expires_at_unix_ms` unmodified to `stellar_trustline_commit`.

**Arguments:**
- `chain_id` (string, required): CAIP-2 chain identifier.
- `from` (string, required): G-strkey of the account that holds the trustline.
- `asset` (string, required): A bare code such as `"USDC"`, resolved through the pin table, or `"CODE:G…ISSUER"`. A SAC `C…` address returns a typed error.
- `limit_stroops` (string, optional): Trustline limit in stroops as a decimal string. Absent sets the protocol default (`i64::MAX`); `"0"` removes the trustline.
- `fee` (string, optional): Classic fee per operation: `<stroops>`, `auto`, or `auto:pNN`. On resume, policy, cap and balance checks use the retained fee.
- `business_id` (string, required on `stellar:mainnet`): 1 to 64 printable ASCII characters without a space, naming this value operation. A mainnet retry with the same id returns the stored operation. On another chain a supplied id is validated and echoed.

**Returns:** `{envelope_xdr, nonce, expires_at_unix_ms, simulation, preview, operational}`.

**Annotations:** `readOnlyHint=false`, `destructiveHint=false`.

## stellar_trustline_commit

Commit step for `stellar_trustline`: compares the rebuilt `ChangeTrust` envelope, checks the issuer, witness and signer, consumes the nonce, signs via the profile keyring and submits. A mainnet commit of an intent stored under `business_id` needs no `nonce`, `expires_at_unix_ms` or `envelope_xdr`: it rebuilds the envelope from that intent with a fresh sequence and deadline at the fee per operation of the prepared envelope, and verifies no nonce. Configured mainnet writes require a feature-enabled build and per-action authorization. Carries the same pre-send endpoint-identity probe, signature-binding check and submission record as the other commit tools.

After compaction, pass the original envelope so the server can compare the holder and terms with the retained digest. If it is absent or does not match, the server returns `operation.business_id_conflict`. Check `stellar_transaction_status` before using another id.

**Arguments:**
- `chain_id` (string, required): CAIP-2 chain identifier (same as simulate).
- `from` (string, required): G-strkey of the trustline account (same as simulate).
- `business_id` (string, required on `stellar:mainnet`): The business id the simulate step named. Another id refuses with `operation.business_id_mismatch`.
- `nonce` (string): Base64 nonce from the simulate step. Required except on a mainnet commit of an intent stored under `business_id`.
- `expires_at_unix_ms` (number): Expiry from the simulate step. Required as `nonce` is.
- `envelope_xdr` (string): Base64 envelope from the simulate step. Required as `nonce` is. The commit derives the asset, issuer, and limit from it.
- `approval_nonce` (string, optional): Approval nonce from the simulate step's `approval` block. Required, with `approval_attestation`, when the simulate step reported that approval is required.
- `approval_attestation` (string, optional): URL-safe base64 attestation that `stellar-agent approve` writes after the operator confirms.

**Returns:** `{tx_hash, ledger, cross_check}` on success.

`stellar_trustline_commit` reads the issuer again and verifies the stored
clawback opt-in for that trustline. An absent issuer refuses `trustline.gate_refused`.
Both tools read the issuer under the same deadline as the holder. A timeout
returns `network.endpoint_not_ready`. Other issuer read errors keep their own codes and scrubbed messages.
Clawback without a current, verified opt-in refuses
`trustline.clawback_opt_in_required`, including when the issuer enables clawback
after prepare. Nothing is signed and no new approval is minted.
Re-invoke `stellar_trustline` to obtain a new opt-in request.
A verified opt-in permits the commit to continue to its witness.

The commit obtains its unvalued witness before nonce consumption and signer
loading. `cross_check` reports `passed` with provider and ledger, or `skipped`
with a reason. A witness refusal keeps the nonce usable.

**Annotations:** `readOnlyHint=false`, `destructiveHint=true`.

**Fee cap:** Before signing, the presented envelope's per-operation fee is
checked against the effective signed/profile `classic_max_fee_per_op_stroops`. A fee above the
cap returns `fees.percentile_exceeds_cap` with a message naming the envelope's
fee. Prepare the transaction again with a fee within the cap. If an operation
record stores the envelope, first let the record's window end, then prepare under
a new `business_id`. A mainnet action without an effective cap returns
`validation.mainnet_fee_cap_required`.

**Error codes:** `nonce.expired`, `nonce.replayed`, `simulation.divergence`,
`fees.percentile_exceeds_cap`, `validation.mainnet_fee_cap_required`,
`network.witness_unavailable`, `policy.engine_required`, `policy.approval_required`,
`policy.approval_rejected`, `policy.approval_consumed`,
`network.endpoint_network_mismatch`,
`network.endpoint_identity_unavailable`, `network.rpc_credential_refused`,
`auth.keyring_not_found`, `network.envelope_signed_for_mainnet`,
`network.envelope_signature_unverifiable`, `network.envelope_unsigned`,
`submission.tx_timeout`, `submission.tx_already_submitted`, `submission.hash_mismatch`,
`submission.record_unavailable`.
Clawback re-check refusals use `trustline.gate_refused` or
`trustline.clawback_opt_in_required`, as described above.

**Approval outcomes:** `policy.approval_required` means no valid approval was presented: retry the commit with `approval_nonce` and `approval_attestation` once the operator approves. `policy.approval_rejected` means the operator declined: stop retrying.

## stellar_transaction_status

Reconciles one submitted transaction against the chain; for an ordinary testnet exposure it records a reported success on the wallet's record of it.

**Arguments:**
- `chain_id` (string, required): CAIP-2 chain identifier.
- `tx_hash` (string, optional when `business_id` is given): 64 lowercase hex characters: the `details.tx_hash` a `submission.tx_timeout` response carries.
- `business_id` (string, optional when `tx_hash` is given): business id of a retained operation, on either network. With `tx_hash`, both must name the same operation. An unknown id returns `operation.unknown`.
- `retry_recovery` (boolean, optional, default `false`): starts one new bounded evidence run for this hash's stopped mainnet attempt, also before its retry time or after `RetriesExhausted`. It never resubmits and has no effect on testnet.

**Returns:** `{tx_hash, chain_status, ledger, record, reservation, operation}`, plus `business_id` when supplied and `recovery` for a managed mainnet attempt, a protected testnet target, a detached mainnet or testnet subject, or a recovery refusal. The selectors resolve from the authenticated window before settlement readiness or any client. `operation` is the stored operation projection, or `null` for a hash that no retained operation exposed. A call with `business_id` alone and no exposed hash returns the five hash fields as `null` and reads no network. For an ordinary testnet exposure, `chain_status` is what the endpoint reported (`SUCCESS`, `FAILED` or `NOT_FOUND`). On mainnet, every wallet-owned subject without a checked decision reports `UNKNOWN` (including orphan receipts, cleared receipts, claims without receipts, and unenabled mainnet profiles); on mainnet only an unrecorded hash uses the primary lookup. A testnet operation or tombstone that opened with `mainnet-equivalent` protections answers from its cached results, `UNKNOWN` without a checked decision, with no primary lookup; the server skips settlement and paired recovery if either the testnet profile or the record has mainnet protections.

- `recovery` is `{attempts, refusal}`, plus `subject` when a detached wallet-owned mainnet or testnet subject is present. Each attempt carries `operation_id`, `attempt_index`, `tx_hash`, `result` (`Included`, `NeverApplicable` or `NeedsEvidence`) and its fields, `settlement_commit_id` (the authenticated decision's commit identifier, or `null`), `last_reason` (the underlying reason of `RetriesExhausted`, or `null`), `class`, `earliest_retry_ms`, `reservations` and `next_unread`. `refusal` is `{code, state_unavailable}` or `null`.

- `record` is the wallet's record of the submission, or `null` when it holds none: `settlement_evidence`, `settlement_decision_id`, `envelope_hash`, `status`, `failure_code`, `release_code`, `ledger`, `source_redacted`, `sequence`, `submitted` and `reservation_open`. The record is display data. `settlement_evidence` is always `"unavailable"`, and `settlement_decision_id` only locates an authenticated accounting decision. Once the reservation's accounting horizon has passed, a `pending` or `ambiguous` receipt reads `ambiguous` with `release_code` `submission.accounting_expired`, the outcome unknown. A receipt with any other status keeps its status and code, and every receipt the expiry projects onto carries its `settlement_decision_id`. A receipt can also carry `submission.sequence_consumed` or `submission.time_bound_passed`, which name an observation and release nothing. Read `status` and `release_code`, not `reservation_open`.
- `reservation` is a hold that remains after reconciliation, `{envelope_hash, operator_required}`, or `null`. In legacy testnet reconciliation, `operator_required: true` marks a reservation whose receipt is missing and whose submission ledger is below the endpoint's retention floor. An endpoint answer alone does not resolve that hold. A time-bounded one ends at its accounting horizon; an untimed one needs the operator's `stellar-agent tx receipt clear`. Managed mainnet attempts and testnet attempts opened under protection follow checked recovery decisions. Legacy reconciliation asks the primary only about an ordinary testnet hold. It keeps a hold pending when the operation that exposed it opened protected, and when no operation links it while the profile, its stored profile file, the window or a witness anchor shows protection.

The tool reconciles a submission by its receipt, or by its reservation when the receipt is missing, and sends nothing.

**Annotations:** `readOnlyHint=false`, `destructiveHint=false`. The call moves no value and can change the wallet's record. Legacy testnet reconciliation records success reports and accounting expiry; a failure report leaves the receipt and reservation unchanged. Checked recovery appends the `operation_transition` audit row before committing the decision and aborts on an append failure. Only the receipt projection can remain pending after the commit. Receipt display data alone selects no audit row.

**Error codes:** `validation.address_invalid`, `validation.usage_error`, `operation.unknown`, `network.mainnet_write_forbidden`, `submission.record_unavailable`, `network.rpc_unreachable`, `audit.chain_key_unavailable`, `audit.tip_anchor_mismatch`.

## Unresolved submissions

Three error codes describe a submission whose outcome the wallet cannot settle on its own. All three carry a `details` object alongside the redacted message, and all three are resolved the same way.

| Code | What happened |
|---|---|
| `submission.tx_timeout` | The submission ended without a confirmed outcome: the confirmation deadline passed, the endpoint reported an unexpected status, or a transport failure struck during or after the send. It may still apply; settle it by its transaction hash. |
| `submission.tx_already_submitted` | On standard testnet, a pending record already holds this transaction's source account and sequence, or, under a policy with a stateful criterion, the spending window already holds these signed bytes. On mainnet, any unresolved owner (receipt or claimed authorization without checked release evidence) holds that source and sequence, refusing before signing with only the blocking owner's `details.tx_hash` and `retry_time_unavailable: "MissingBound"`. Nothing was sent. |
| `submission.hash_mismatch` | The endpoint reported a transaction hash that does not describe the transaction that was sent. |

`details` carries:

- `tx_hash`: the transaction to reconcile, 64 lowercase hex characters, in full.
- `envelope_hash`: the submission record's identity, which `stellar-agent tx receipt clear` takes. Present where the reporting surface holds signed bytes matching `tx_hash`, the DeFi verbs included; omitted on sequence conflicts. Recover it from `stellar_transaction_status`'s `record.envelope_hash` when it is absent.
- `timeout_seconds`: present on `submission.tx_timeout`.
- `server_tx_hash`: present on `submission.hash_mismatch`.
- `recovery`: `result: "NeedsEvidence"`, `reason: "RecoveryRequired"`, `next_action: "TargetedStatus"`, and `earliest_retry_ms` (six seconds after the matching signed envelope's maxTime, in Unix milliseconds) or, without a matching finite bound, `retry_time_unavailable` (`MissingBound` or `Overflow`).
- `outcome`: always `"unknown"`.
- `reconcile_with`: `"stellar_transaction_status"`.

**Recovery protocol.** Call `stellar_transaction_status` with `details.tx_hash`. Do not re-simulate, rebuild, or resubmit the payment: the transaction may still apply, and the sequence number it consumes may already be spent by it. On standard testnet, a second submission at that sequence is refused with `submission.tx_already_submitted` while the first one's receipt remains pending. On mainnet, any unresolved owner at that source and sequence refuses before signing until checked recovery establishes release, even after a primary-only success report, failure report, accounting expiry, or operator clear. The following endpoint-reporting rules describe legacy reconciliation of an ordinary testnet exposure. A reported failure or missing transaction alone does not release possible spending:

- `SUCCESS`: the endpoint reports that the transaction applied. The receipt records `success`, unless it belongs to an untimed reservation and already records another outcome, which it keeps. A time-bounded reservation keeps counting through its accounting horizon. An untimed one has no horizon, and a testnet classic commit that reserved spending makes one: it stays open, with `record.reservation_open: true`, until the operator runs `stellar-agent tx receipt clear <ENVELOPE_HASH> --acknowledge --acknowledge-unbounded`. A commit whose policy produced no window entries holds nothing and answers `record.reservation_open: false`. No submitted row is written, and the pending row stays open.
- `FAILED`: the endpoint reports that the transaction applied and failed. The report changes neither the reservation nor the receipt, and no `value_action_failed` row is owed.
- `NOT_FOUND`: the endpoint has no record of it. Within the retention window, an observed ledger close time strictly past its time bound, or a source account sequence that has reached the transaction's, is followed by a second transaction lookup. Neither observation proves that the transaction can no longer apply. A second `NOT_FOUND` keeps the reservation, and a `SUCCESS` is recorded as above. Without such an observation the record stands: call again later.

Accounting expiry ends a reservation whatever the endpoint reports. Timed exposure's accounting-expiry horizon starts with the later of its recorded execution bound and first local success observation. Add the longer of the admitted and stored windows, then retain any longer recorded accounting horizon. A queried window can lengthen counting only while the exposure remains open. Once every affected stored horizon has passed, accounting expiry removes the exposure from all windows; `total_budget` stays charged. Expiry uses this host's clock and leaves the chain outcome unknown. A `pending` or `ambiguous` receipt then reads `ambiguous` with `release_code` `submission.accounting_expired`. A receipt with any other status keeps its status and code, and every projected receipt carries the decision identifier. An absent receipt is rebuilt from the committed expiry. The expiry owes one `submission_accounting_expired` audit event, which the call delivers from the authenticated window state. Repeated calls append no second event, and no `value_action_failed` row is written. A reservation without a time bound has no accounting horizon.

Checked recovery requires matching evidence from the primary RPC and settlement oracle for mainnet attempts and testnet attempts opened under protection, and runs only while the profile is protected.
The legacy reconciliation pass sends no chain request on mainnet and keeps unexpired reservations pending.
For an authenticated classic attempt, transaction status reports cached recovery evidence or `UNKNOWN` without an additional transaction lookup.
A committed checked success projects a `success` receipt; checked failure projects `failed`, and checked non-inclusion projects `ambiguous` with `accounting.released_on_evidence`.
These decisions govern the attempt's accounting and audit obligations; the legacy reporting-only rules above do not describe them.
For every wallet-owned mainnet subject without a checked decision, including orphan receipts, cleared receipts, claims without receipts, and unenabled profiles, transaction status reports `UNKNOWN` without falling back to a primary-only answer. On mainnet only a hash the wallet never recorded uses the primary lookup.
A testnet operation or tombstone that opened with `mainnet-equivalent` protections follows the same rule from its cached results, whatever the profile's current setting: an attempt without a checked decision reports `NeedsEvidence` with its stored reason, and a compacted tombstone without one reports `UNKNOWN` with no `recovery` object. Its paired recovery and its settlement through this server are deferred, so no endpoint answer settles it here.
Accounting expiry runs before the legacy pass considers any chain request, so an expired reservation ends without an endpoint lookup.

On a mainnet profile the wallet's commit tools build classic envelopes with
a deadline at most 120 seconds after the build, so their accounting horizon
is bounded. On a testnet profile they build classic envelopes without a time
bound. A presented envelope, such as one the SEP-43 tool submits, can carry a
time bound, and so can the inner transaction of a fee-bump.

A `release_code` is display data and releases nothing by itself: a receipt
that carries one while its reservation is still held is reconciled like any
other. A receipt that reads `ambiguous` with no `release_code` names an
outcome nothing establishes, and no row is written for it.
When the expiry event cannot be delivered, for example because another process
holds the profile's audit writer, the call still answers. It logs the refusal,
and the event stays owed until a later call delivers it.

Automatic reconciliation applies the same checks when the receipts file is
absent. A standard testnet success report or an accounting expiry restores the receipt's
transaction identity from its authenticated reservation.
An approval nonce is held durably in its submission receipt before sending. If
the approval-store consumption write fails, the commit gate still reports
`policy.approval_consumed`; a status call completes the owed write. Repeating
status is safe.

In legacy reconciliation of an ordinary testnet exposure, no endpoint answer establishes the outcome of a submission whose ledger has fallen outside the endpoint's retention window. When the endpoint answers `NOT_FOUND` for it, `stellar_transaction_status` reports a `pending` or `ambiguous` receipt as `ambiguous` without adding a `release_code`. When its receipt is missing and no success is recorded on the reservation, it reports a `reservation` with `operator_required: true`. A `SUCCESS` is recorded as above, and an untimed reservation's receipt that already records an outcome keeps it. A time-bounded reservation still ends at its accounting horizon without an operator clear. Once its execution bound has passed, an eligible receipt clears with `stellar-agent tx receipt clear <ENVELOPE_HASH> --acknowledge`, and the bounded spend stays charged through the horizon. An untimed hold clears with `--acknowledge --acknowledge-unbounded`.

On a standard testnet profile, a send the endpoint refused outright returns the refusal's code at the send, not `submission.tx_timeout`. When `sendTransaction` answers `ERROR` with a transaction result, the endpoint has reported a validation error for the envelope. The commit returns that error's code, and the wallet never sends those bytes again. The bytes did leave the wallet, so the receipt stays `pending`. The pending row and the reservation stand through the accounting horizon, and an operator clear of the receipt keeps a bounded spend charged until then. A reservation without a time bound has no accounting horizon, so the clear needs `--acknowledge --acknowledge-unbounded`. A copy relayed elsewhere that later becomes valid counts against the window while the reservation stands.

On a mainnet profile no second endpoint confirms a refusal at the send, so the commit returns `submission.tx_timeout`. The receipt, the pending row and the reservation stand until checked recovery establishes the outcome; accounting expiry ends rolling window counting without establishing chain outcome or sequence release, and an operator clear permanently cancels the business operation without proving sequence release while keeping its unknown exposure recoverable through checked recovery. A consumed sequence alone releases no spending. Untimed exposure has no accounting horizon. Checked recovery cannot prove its non-inclusion. It stays counted until checked recovery proves inclusion or an operator clears it with `tx receipt clear --acknowledge --acknowledge-unbounded`. After checked inclusion, confirmed debit or fee records age out of their recorded windows.

No recovery path sends a transaction again.

For transaction submissions, `submission.record_unavailable` means the wallet could not write the pre-send record. The wallet did not submit the transaction. Fix the local problem before retrying. The receipt store may be unwritable, the spending-window file unreadable, or the audit log unable to accept a new row. If the tip anchor does not cover the pending audit row, the message includes `audit.tip_anchor_unavailable`.

For `stellar_x402_create_payment` and `stellar_x402_authenticated_payment`, the same code with `payment withheld while recording release` means the signed re-simulation already reached the RPC. The wallet could not confirm release and returned no payment signature. Check settlement before paying again. A new `business_id` can pay twice while the authorization remains valid through the ledger named in the error.

Every submitting tool reports these codes, `stellar_dex_trade`, the two vault tools and `stellar_sep43_sign_and_submit_transaction` included. The SEP-43 tool keeps its own `status: "pending"` response shape for a timeout and records the submission the same way, so `stellar_transaction_status` reconciles it too.

An operator policy that lists tools explicitly must include `stellar_transaction_status`, or a timed-out submission cannot be resolved through this server.

## SEP-43 signing

All four SEP-43 signing tools require standard testnet. A mainnet profile refuses with `network.mainnet_write_forbidden` and a protected testnet profile with `profile.protected_writes_unavailable`, before any key access or request. For transactions and authorization entries, a caller `address` or `network_passphrase` that does not match the profile refuses before anything is charged.

Both SEP-43 transaction tools, `stellar_sep43_sign_transaction` and `stellar_sep43_sign_and_submit_transaction`, decide each payment in a caller-supplied transaction under its payment tool's rule and charge the policy windows before the signer loads. The charge stands through a signer, signing or send failure, and repeated sign-only calls charge again. The pending row of the submitting tool and the `opaque_payload_signed` row of the sign-only tool carry the allowed payment legs. `stellar_sep43_sign_auth_entry` decides each token transfer its signer's account authorizes under the `stellar_pay_commit` rule, charges those payments and its own count before the signer loads, and records the legs in its `opaque_payload_signed` row; an approval requirement refuses with `policy.approval_required_unsupported`. The SEP-43 library interface itself evaluates no policy; this decision belongs to the MCP tools. An operation of another source account counts only when that account's signer set, read once per call, lists the wallet key; a failed read refuses with its own code.

Both transaction tools accept two optional arguments for an approval requirement:

| Argument | Meaning |
| --- | --- |
| `approval_nonce` | The `approval_nonce` of the approval response this call repeats. |
| `approval_attestation` | The operator's attestation for that nonce, which `stellar-agent approve` records. |

A transaction of one payment, path payment, account creation or trustline change that needs approval returns `{ "approval": { approval_nonce, profile, chain_id, expires_at_unix_ms, reason, instructions } }` and signs nothing. The repeat with the same `transaction_xdr` and both arguments signs and spends the approval. The sign-only tool spends it before it returns the signature. Any other shape refuses with `policy.approval_required_unsupported`.
