# Security and safe operation

Both builds enforce minimum policies for protected profiles with a version 2
body and either protections table. Every rule must name the actual chain.
Runtime verification refuses test owner-key files before pin changes.
Selected installation verification grants evidence, not signing capability.
It checks stored, supplied and verified protection requirements, actual chain,
and consumed primary/oracle configuration. It does not probe endpoint health.
Protected testnet V1 initialization authors an actual-chain unsigned draft.
Enrollment and installation enablement work in both builds.

See [Mainnet configurations and scope](https://github.com/Soneso/stellar-agent-wallet/blob/main/docs/getting-started.md#mainnet-configurations-and-scope)
for build configuration, admitted operations, and exclusions.

The wallet evaluates policy on gated signing paths and enforces approvals on
its two-phase MCP actions. Use those tools for agent payments, account creation,
trustlines, and claims; the CLI serves reads, setup, and operator ceremonies.
CLI signing coverage varies by verb; see
[signing coverage](cli-reference.md#signing-and-approval-coverage).
Approval is cryptographically bound to the exact transaction. The audit log
records transaction submissions, signed authorizations, approvals, and explicit
key-management and lifecycle events. MCP balance reads add no audit rows. A payment
simulation adds no invocation row; under V1 it can reconcile overdue
reservations and deliver owed accounting events. MCP tools expose no signing seed
or operator approval command. A process running as the operator's OS user holds
the operator's authority; the wallet does not distinguish it from the operator.
See the [trust model](../SKILL.md#overview) for the current limits.
This file describes the security
model an operator should understand and the safe-operation rules an agent must
follow. For the tool list and argument shapes see `./mcp-tools.md`.

After name reconciliation, the CLI and the MCP server compare keyring entries with sibling
profile files in the same profiles directory. Protected-profile conflicts (mainnet and
protected testnet) refuse with `profile.key_scope_conflict`; standard testnet conflicts
warn and keep the verb's behavior.
The check includes wallet keys, provider credentials and derived entries.
Provider credentials may share with other provider credentials, but cannot share
with wallet or derived entries. Two fields in one profile cannot name one entry,
and the owner account must be `default`. Explicit wallet references must be set
in the file; an out-of-scope overlay is a conflict.
A protected profile's `policy_window_state_key_id` must name its default entry,
`stellar-agent-policy-window-<name>` with account `default`, even when the file
sets it explicitly. The policy pin and enablement nonce sit beside
that entry, so another entry would start from an empty pin and nonce.

A copied profile file, including a backup in that directory, counts as a sibling.
If this profile names a sibling's entry, give this profile its own entry.
If the sibling claims this profile's canonical entry, correct the sibling file.
Moving an enrolled reference orphans its stored key; enroll or rotate at the new
entry before use. An unreadable sibling warns and is skipped on every chain,
except for message signing, which refuses it with `profile.key_scope_conflict` on
every chain.
An unreadable selected document or profiles directory refuses on protected
profiles and warns on standard testnet. `profile show` still displays the
document for diagnosis.

`profile reset-window-state` writes its `policy_window_state_reset` audit row,
with the wiped accrual, before it mints a key, advances the generation or
replaces the store. A reset whose row cannot be written does not happen.
Reset requires `--owner-secret-env VAR` with the owner's seed whenever a policy
pin, an enablement nonce, or an enrolled owner exists, on testnet and mainnet.
The pin selects the owner first; without a pin, the enrolled owner signs. An
enablement nonce without a pin refuses. Only ownerless state permits an
unsigned reset. With the flag, the row records that owner's signature
over the profile, chain, store digest, generations, bounded reason, request id
and the store's challenge. The store verifies that signature under its lock
before the row. Owner, pin and signature refusals write no reset row and change
no store state.
The `profile` section of `./cli-reference.md` describes the row, the refusals,
and the failure windows.

The reset requires a current tip anchor before and after its row. If repair
fails, `audit.chain_key_unavailable` carries `audit.tip_anchor_unavailable`,
and the window state and generation remain unchanged. A reset row can therefore
describe an attempted reset that did not take effect.

## Quick rules for an agent

- Guard against address poisoning: an attacker can send a small payment from a
  look-alike address so it appears in your account history. Select the destination
  from a trusted record. Never copy destinations from recent account history.
  Compare the whole address with the trusted record before sending.
- Branch on the result envelope and wire codes. Never re-issue a refused commit
  with an altered amount, asset, or destination to "get around" a deny.
- A `policy.approval_required` or `RequireApproval` outcome means a human operator
  must run `approve` out-of-band. Wait for that; do not retry in a loop.
- Amounts are decimal strings with a unit, e.g. `"10 XLM"` or `"2.5 USDC"`. Never
  a JSON number.
- Asset is `"native"` / `"XLM"` for the native asset, or `"CODE:GISSUER"` for an
  issued asset, e.g. `"USDC:GA5ZSE...KZVN"` (the issuer is a G-strkey).
- `chain_id` is the CAIP-2 id (`stellar:testnet` or `stellar:mainnet`) and is
  required by most MCP tools. Where it is omittable (the SEP-43 read tools) it
  defaults to the active profile's chain; the wallet's default network is
  `stellar:testnet`.
- Default builds from this repository carry `mainnet-write`. Mainnet writes
  require installation setup. `allow` signs under policy authority, and
  `require_approval` needs a verified approval. Excluded operations refuse with
  their own codes.
- A single-use nonce is minted by the wallet at simulation time and must be passed
  back unchanged at commit time. Do not generate, cache across restarts, reuse, or
  mutate it.

## The result envelope

Every tool returns one envelope shape, with five success-path exceptions:
`stellar_toolset_list` returns a bare JSON array, and `stellar_dex_trade`,
`stellar_dex_quote`, `stellar_defindex_vault_deposit`, and
`stellar_defindex_vault_withdraw` return a bare object carrying a `status`
field. Their business errors use the envelope.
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

```json
{ "ok": true,  "data": { ... }, "request_id": "..." }
{ "ok": false, "error": { "code": "...", "message": "..." }, "request_id": "..." }
```

- `ok` is the boolean success flag. Branch on it first.
- On success, read `data`. On failure, read `error.code` (a stable wire code) and
  decide what to do from the code, not by parsing `error.message`.
- `request_id` correlates the call with its audit-log entry; carry it in logs and
  bug reports.

Wire codes are stable and closed-set. Treat the code as the contract; the message
is human-facing detail and may change.

## Dedicated wallet user

A non-admin wallet account separates its files and platform keyring from
operator processes. Root-owned wrappers constrain delegated commands and
construct a clean environment. The fixed profile is `mainnet`.
Wallet-user code can read keys while the keyring is unlocked.
Unlock lasts until reboot or explicit lock; the operator unlocks after each boot.

`profile policy-check` validates unsigned stdin without keyring or pin access.
`--origin` exits 0 for local-only, 3 for a declared origin, and 65 for invalid input.
Origin and certificate pin must appear together, including before signing.
`profile apply-fragment` replaces allowed provisioning fields only after loader validation.
Its final stderr line lists credential roles; refusal preserves the profile bytes.

Mainnet approval offers `--open-by-operator` on serve, credential enrollment,
and one-shot approval. It prints one single-use URL on stderr and creates
no browser handoff. Presence verification, expiry, and enrollment codes remain required.
An installed body declaring a signed origin refuses before ceremony resources
with `approval.origin_signed_remote`, even before signing.

See the [dedicated-user deployment page](https://github.com/Soneso/stellar-agent-wallet/blob/main/docs/dedicated-user.md) before granting the wrappers through sudoers.

## Self-custody and the platform keyring

Keys are never stored in configuration. A profile is a per-environment TOML
file (schema version 2, or version 3 for a protected testnet profile) that binds
a CAIP-2 chain id, a protection level, an RPC endpoint, keyring entry
references, thresholds, and the active policy engine. It holds no key
material. An endpoint URL can embed a credential in its path or query on any
network. Protected profiles refuse a username or password in the URL.

- Each `*_key_id` field in a profile is a keyring entry reference: a
  `service` + `account` pair that names a platform-keyring secret. It is never the
  secret itself.
- The signing seed, the nonce key, and every HMAC key (attestation, audit-chain)
  live in the platform keyring: macOS Keychain, Linux Secret Service, Windows
  Credential Manager.
- The TOML names keys but does not contain them, so profile TOML is safe to back
  up when no endpoint URL embeds a credential. The profile's `Debug` output additionally redacts `rpc_url`,
  `secondary_rpc_url` and `oracle_provider_url`, since those may embed RPC credentials.
- The core library compiles under `#![forbid(unsafe_code)]`. Secret material is
  never written to logs at any level.

The custody boundary is the keyring secret. An attacker who already holds the
seed, nonce key, or HMAC keys is outside the threat model; everything below
assumes those secrets stay in the keyring.

## The unlock window: clock-checked seed access in a zeroize-on-drop home

When a CLI command signs with a seed read from a `--*-secret-env` variable, the
32-byte signing seed is loaded into a short unlock window. Keyring signers, the
Ledger, and the MCP server never enter it. A keyring signer loads its key for
each signature into a zeroize-on-drop buffer without a memory lock. The unlock
window works as follows:

- The wallet allocates an isolated zeroed home, attempts the configured memory
  lock, then copies the borrowed seed and builds its signing key in it.
- The clock bounds wallet seed access and transfer. The default is 30 seconds;
  `wallet.unlock_ttl_seconds` accepts 1 through 600 seconds and refuses other values.
- When the lock succeeds, the seed and the signing key built from it stay in
  one locked, zeroize-on-drop page while their wallet or signer holds them.
  That page is not written to swap, but a hibernation image of the whole memory
  still holds it. Drop zeroizes the key and seed before unlocking and freeing,
  including on panic unwind.
- The owner ceremony clears its parsing buffer before the signing operation
  runs. Copies that the strkey parser, signing library, and compiler make while
  a key is built or read or a signature is computed are not locked and are
  zeroized where those libraries allow. The wallet does not claim that no copy of a seed
  reaches swap.
- Testnet environment signers keep the seed for the command, which can outlast
  the TTL.
- An exported seed stays in the environment of the process and of every process
  the shell starts, for their whole life; copying and dropping it inside the
  wallet does not erase it. Runtime signing on protected profiles refuses
  environment seeds; mainnet signs with the enrolled seed in the keyring or with
  a Ledger that holds the enrolled key. On Linux the CLI marks
  itself non-dumpable before it starts any thread, so other processes of the same
  user cannot read its memory or environment or attach to it; the shell that
  exported the variable is not protected. On macOS and Windows the CLI sets no
  such flag.

The `mlock_required` posture in `[wallet]` controls what happens when pinning
fails:

| Value | Behavior on `mlock` failure |
|-------|------------------------------|
| `true` (default Linux/macOS) | Fail closed: unlock aborts, seed zeroed. |
| `"warn"` (default Windows) | Proceed with unprotected memory; emit a warning. |
| `false` | No lock attempted, no warning; operator accepts swap-disclosure risk. |

The strings `"true"` and `"false"` act as `true` and `false`.

The posture is set in the profile file and is not overlayable.

On failure the wallet emits a structured warning carrying `profile`, `reason`, and
`errno` only. No path logs the seed.

```toml
[wallet]
mlock_required = true       # default on Linux/macOS
unlock_ttl_seconds = 30     # default; 1 through 600 honored
```

Operational implication for an agent: the window is short. Do not assume an unlock
persists between unrelated calls; each signing action stands up its own bounded
window.

## Mainnet authorization boundaries

Default builds from this repository carry `mainnet-write`. With the feature on, only a typed
authorization issued for the action can satisfy the mainnet-write guard, and
the binary attests its feature state. A build with `--no-default-features` has
the feature off, and no code path in it can satisfy the guard.
The guarantee has one precondition: the claim holds only under the dependency
set pinned and verified by the release.

Builds with the feature on admit only configured operations. See the local
[CLI](cli-reference.md#mainnet-write-behavior),
[MCP](mcp-tools.md#classic-mainnet-authorization), and
[policy](profiles-and-keys.md#mainnet-policy-body) references for setup.
Policy evaluation alone grants no authority.
The wallet's own signing paths sign mainnet payloads only under mainnet
authorization. The library signers enforce it too: every `Signer`, the public
keyring handle included, signs a mainnet transaction or Soroban authorization
payload only under a mainnet authorization. Code running as the same OS user
with access to a keyring entry can read its seed directly. The keyring entry
is the custody boundary.
Authorized signing and submission independently check sealed authority.
Durable consumption precedes sending.
A signer can run before verification rejects its signature.

| Profile | Noop policy decision |
|---|---|
| Standard testnet | Allow. |
| Protected profile (mainnet or protected testnet), non-destructive tool | Allow. |
| Protected profile, destructive tool | Refuse with `policy.engine_required`. |

Smart-account multicall independently requires V1 even on testnet.
Mainnet and protected testnet selection require an explicit profile. Mainnet writes require a dedicated
nondefault profile and matching stored chain, endpoint, oracle host, and
installation binding. The owner-signed policy names both the endpoint host and
the oracle host, and a mainnet signature accepts a cross-check witness only
from the signed oracle host. Of the witness inputs, the owner signs the oracle
host and the per-asset cross-check thresholds; the oracle URL's scheme, path,
and credentials and the oracle provider record are unsigned profile fields.
Friendbot remains scoped to testnet and futurenet. MPP, smart-account writes,
DeFi, pool submission, generic signing, and toolset rule creation are excluded on mainnet.
On mainnet, `stellar_toolset_invoke` admits only its exact `stellar_pay` and `stellar_pay_commit` actions; every other toolset action refuses.

In builds without `mainnet-write`, the four classic prepares refuse a mainnet
profile at entry with `network.mainnet_write_forbidden`, before any endpoint request.
On testnet and in builds with `mainnet-write`, prepares probe the endpoint before
action reads on their client. Commits probe after entry admission.
Submission checks the sending client again. The endpoint network binds every
signature. `network.envelope_signed_for_mainnet` means verification fails under
the endpoint network and succeeds under mainnet. The identity answer also
carries the endpoint's protocol version. This release supports protocols 29
and 30. Protected profile probes refuse other versions with
`network.unsupported_protocol_version`. Standard testnet and matching custom
passphrase probes warn instead. Ordinary submission refuses mainnet before
this rule.

After authorization refusal, report the failed action to the operator.
Do not switch networks, nor point at a different RPC endpoint to get past a
binding refusal. A retry requires fresh preparation and fresh approval.
After enablement or policy signing, restart the MCP server. Stale startup
bindings require restart; missing authority names its prerequisite.
A submission timeout has an unknown outcome and requires reconciliation.

## Arguments are never logged: only key names

The audit log records the **argument key names** (`arg_keys`), never the argument
values, at any log level. The same redaction discipline applies to wire output:

- Strkeys (`G`, `C`, `T`, `M`, `W`, and `P`) appearing in a decision reason are
  redacted to first-five-last-five, e.g. `GABCD...VWXYZ`.
- Transaction hashes are redacted to first-eight-last-eight.
- The `envelope_hash` is recorded unredacted because it is a SHA-256 digest
  carrying no user data.

On the classic and x402 paths, server-derived text that the wallet does not
validate to a fixed shape reaches an error, a tool result, or a log line
scrubbed. Values validated to a fixed shape (an LDH endpoint host, strkeys, the
network, amounts) are printed as validated. The scrub covers RPC errors, the
simulation `error`, SEP-10 and stellar.toml answers, and x402 header fields.
Each URL keeps its host and port, and each whitespace run becomes one space.
Other control characters and non-ASCII characters become `\u{...}` escapes, and
the text is cut at 200 characters. An error quotes the text.

At the MCP boundary, account, strkey, and contract-id fields inside a deny reason
are redacted before they cross the wire. Policy deny states that an attacker could
otherwise probe are collapsed. The commit-path verifier maps missing, expired,
and invalid approvals onto `policy.approval_required`, so a caller cannot tell
which of those states a nonce is in. A live rejection keeps `policy.approval_rejected`. An approval held by
a submission receipt keeps `policy.approval_consumed`.

On a protected profile, a proof of another operation keeps
`policy.approval_consumed`, and a repeated proof of a completed payment returns
`policy.approval_required`. A revoked approval keeps `approval.revoked`. A
verified approval whose queued consent row has no exact Delivered evidence keeps
`approval.consent_undelivered`.

On standard testnet, a live consumed approval keeps `policy.approval_consumed`.
An entry with a non-canonical payment destination or an inconsistent recovery
binding keeps `approval.entry_inconsistent`.

Agent rule: do not depend on argument values appearing in the audit log; they do
not. Correlate with `request_id`, the envelope hash, and `arg_keys`.

## The wallet-issued single-use nonce for commit

The MCP server mints a nonce at simulation time and verifies it at commit time
through a single-use replay window.

- A nonce is 48 bytes, transmitted as URL-safe base64 with no padding (a 16-byte
  random salt plus a 32-byte HMAC tag). Treat it as an opaque token.
- The HMAC binds the salt, the envelope, the tool name, the `chain_id`, an
  expiry, and a per-process boot value. Change any of those and the nonce does
  not verify.
- It is single-use: presenting the same nonce twice is rejected.
- It is fail-closed on restart: the per-process boot value is never persisted, so a
  nonce minted before a server restart is rejected (`HmacMismatch`) afterward.
- The replay window is in-memory and not persisted across process restarts.

Agent flow:

1. Call the simulate step for a write; the wallet returns a nonce in `data`.
2. Pass that exact nonce, unchanged, to the matching commit step.
3. If commit fails because the nonce is invalid, expired, or already used,
   restart from a fresh simulate. Never fabricate, reuse, or edit a nonce.

A nonce binds the commit to one specific transaction envelope. You cannot mint a
nonce for one envelope and commit a different one.

## Operator approval for gated actions

See [approval thresholds](approvals-and-audit.md#v1-engine) for the `approval_above` criterion.

When the policy engine returns `RequireApproval`, the action does not proceed on
the agent's say-so. It is held in a per-profile pending-approval store until the
operator approves it out-of-band:

```text
stellar-agent approve --id <nonce> --profile <name>
```

`approve` renders a wallet-controlled summary (the destination G-, M- or C-strkey and asset
are validated on deserialize so a hostile entry cannot inject terminal content).
On standard testnet the operator confirms at the terminal, and the command records an
HMAC-SHA256 attestation. On protected profiles consent also needs a fresh WebAuthn
assertion, with user presence and user verification, from an approval
credential in the owner-signed policy; terminal input and the HMAC key alone
record no protected consent. The local browser obtains the signed assertion. Mainnet and protected testnet profiles also support a signed approval origin. The attestation:

- Is keyed by the profile's attestation key, which lives only in the keyring.
- Binds the profile, chain, nonce, subject digest, process uid, approval kind, creation time, expiry, and approver.
  Protected attestations also bind the passkey presence receipt.
- Is recorded one-shot: a nonce that is expired, of the wrong kind, or already
  attested is rejected.
- Is verified in constant time on the commit path.

What this means for the threat model: the attestation proves the keyring holder
ran `approve`. The agent's own UI is not a trust input. An attacker who can write
to the store file can at most delete a pending entry (forcing re-approval, a
denial-of-service nuisance) but cannot forge an attestation, because the HMAC key
is in the keyring, not in the file. After the attestation key rotates,
attestations minted under the old key fail verification. Unattested pending
requests can still be approved under the new key.

Pending entries are kinded: `PaymentSimulated`, `TrustlineSimulated`,
`ClaimSimulated`, `SignWithPasskey`, `RegisterPasskey`, `ToolsetFirstInvokeGate`,
`TrustlineClawbackOptIn`, `RuleProposalSimulated`, `MppChargeSimulated`, `X402Payment`,
`Rejected`, and `Consumed`. The store
holds a single exclusive lock, writes atomically with owner-only permissions, caps
the number of pending entries, and applies a default entry TTL of 24 hours.

### First-invoke gate vs. per-action payment approval

Toolset-routed payments use two distinct controls, and only one is suppressible:

- The **first-invoke gate** (`ToolsetFirstInvokeGate`) fires the first time a
  toolset uses a signing-adjacent capability with no matching grant. Once approved,
  a time-boxed grant (default TTL 30 days) is persisted. Later invocations match
  the grant by toolset, installation, package version and digest, capability,
  destination, asset, and amount range. The grant suppresses only the first-invoke re-prompt.
- The **per-action payment approval** (`PaymentSimulated`) fires on a
  toolset-routed payment when the stricter of the routed and outer policy
  decisions requires approval. Its attestation binds the actual executed
  envelope, or on a protected profile the stored intent of a direct or toolset
  payment.

A matching grant requires a version 3 HMAC that verifies under the profile's
attestation key and profile/chain binding. It must be unexpired, with a lifetime
of at most 30 days, and issued no later than the current time and at or after
the second following the current installation. An invalid install time honors
no grant. Consent issued in the install second re-prompts once. A forged or
edited grant suppresses nothing.

Agent rule: expect a gated action to pause for operator approval. Do not interpret
a `RequireApproval` / `policy.approval_required` outcome as a failure to retry; it
is a hold awaiting the operator. Do not attempt to self-approve through any
agent-controlled surface.

## The tamper-evident audit log

The per-profile, append-only, hash-chained JSONL audit log records transaction
submissions, signed authorizations, approvals, and explicit key-management and
lifecycle events. MCP balance reads and payment simulations produce no automatic
invocation row. Under V1, payment simulations can reconcile overdue reservations
and deliver owed accounting events.
The writer is a per-profile singleton
holding an exclusive lock and appending with an fsync per line; a second opener is
rejected. Files rotate at a size bound with a fixed number of rotated files
retained.

Each entry carries a timestamp, the tool name, the chain id, the argument key
names (`arg_keys`), the envelope hash, the nonce id, the policy decision
(`allow` / `{"deny": "<code>"}` / `require_approval`), an optional decision reason, a
request id, the event kind, and the previous entry's hash. Each entry is
hash-chained to the one before it; each file carries a root-HMAC sidecar signed
with the profile's audit key.

The log records `value_action_pending` before every
value-moving submit that runs with an audit writer (carrying the gate-sized
value legs) and
`keyring_key_written` on each `profile` command that writes a key and on
`counterparty rotate-hmac-key`. It records
`x402_payment_authorized`, with a passed cross-check witness when the payment
required one, before a signed x402 authorization leaves the wallet
in the RPC re-simulation, and `x402_authorization_withheld` when that payment
then fails. The configured RPC can observe the signed authorization during re-simulation.
Approval and rejection rows are written before the decision takes effect.

The `x402_authorization_withheld` stages are `anchor_unavailable`,
`resimulation`, `response_processing`, `encoding`, `payload_release`,
`terminal_approval`, and `release_record`. A failed exposure write counts as `response_processing` before signed re-simulation.
A failed release write counts as `release_record` after re-simulation. The wallet withholds the payment and retains the debit.
The transmit gate checks the anchor before and after its
authorization row. At `anchor_unavailable`, the signature stays in the wallet.
On standard testnet, the spend that policy admitted earlier in the call remains.

On an admitted mainnet server, payload release additionally requires the consumed release
authorization, consumption of any pending approval and a successful release record write. For an authenticated payment, the ephemeral
key signs the SEP-10 challenge and the wallet submits it to the web-auth server
before the payment build. On mainnet, that submission follows the consumption of
its Message authorization.

MPP credentials follow a stricter one-shot rule. Durable state is atomically
claimed before policy accounting or signer access; value budget is recorded
before signing. A post-key-access ambiguity becomes `indeterminate` or
`authorized_withheld`, and the same charge can never sign or deliver again.
Never retry MPP commit or create a fallback payment. Use redacted status, host
receipt recording, and independent transaction reconciliation. MPP is
testnet-only and absent from toolset routing; its configured RPC sees signed
authorization during mandatory re-simulation.

MCP value-signing and commit/submit tools require the audit writer for persisted and synthesized profiles before signing-key access or submission.
CLI value-moving signing verbs require it for persisted profiles. A verb that requires the writer
refuses with `audit.chain_key_unavailable` if the profile's audit chain-root
key was never minted. `profile init` creates the key; for a profile without
one, `profile rotate-audit-key <name>` creates it. `pay`, `claim`, and
`accounts create` fall back to a synthesized profile when no profile is named
and no `default.toml` exists. That profile attempts keyed audit acquisition and tolerates an unavailable key or writer.
A changed audit binding still refuses with `audit.log_binding_changed`. A
profile named through `--profile` or `STELLAR_AGENT_PROFILE` whose file does
not exist refuses with `profile.load_failed`. A profile file whose owner-key
coordinate names another profile refuses with `profile.name_mismatch`. The SEP-43
sign-only pair (`signTransaction`, `signAuthEntry`) runs the same pre-flight
before signing. See [Troubleshooting](troubleshooting.md#audit-key-code).

Operators verify the chain end-to-end:

```text
stellar-agent audit verify <LOG_PATH> --profile <NAME>
```

Verification checks per-entry chaining, cross-file rotation handoff (defeating
file substitution), and, when an HMAC key is supplied, the root sidecar. With
`--profile`, it also checks each keyed entry's tag (`audit.entry_tag_invalid`)
and the keyring tip anchor (`audit.tip_anchor_mismatch`,
`audit.tip_anchor_missing`). See
[`audit verify`](approvals-and-audit.md#audit-verify-command-reference). Failures
use a closed set of wire codes, e.g. `audit.chain_broken`, `audit.rotation_gap`,
`audit.hmac_mismatch`, `audit.hmac_sidecar_missing`. A detected mid-rotation crash
(`audit.partial_rotation`) is surfaced as an error and requires operator
intervention; it is never auto-recovered.

## Reporting a vulnerability

Report security issues privately through GitHub private security advisories on the
repository's Security tab ("Report a vulnerability"). Do not open a public issue,
discussion, or pull request for a security report.

Include a description and impact, steps to reproduce (with any required profile
configuration), the affected version or source build, and any proof-of-concept
input with secrets redacted. Do not include real secret seeds, private keys, or
keyring secrets; a redacted strkey or a SHA-256 digest is enough to identify an
affected account or envelope.

Report an agent bypassing the guardrails, including signing that policy denies,
needs approval for, or that the audit log records.
Unauthorized mainnet signing, payload release, or submission is also in scope. Out
of scope: defects in your own keyring backend, OS, RPC endpoint, or anchor; and
any issue that requires already holding the wallet's keyring secrets, since custody
of those secrets is the security boundary. Two residues remain on mainnet. A
same-user process that holds the attestation HMAC key can wrap a version 5 or 6
record around a user-verified assertion that its own localhost page obtained.
The owner seed admits approval credentials, so signing the policy on a host
where same-user code runs exposes that seed.

For code running as the same OS user, the owner of an enabled mainnet profile
changes only with a statement signed by the previous owner. A verified policy
load requires that statement for a new owner; no public function of a build
without the `test-helpers` feature writes a pin the caller composes. The policy
pin and the enablement nonce that carry this continuity sit at the profile's
default window-state entry, and a protected profile that names another entry is
refused.
Raw deletion or replacement of the pin, enablement, and owner entry outside
the wallet rests on the platform keyring.

## Retained smart-account charges

A bounded invocation charge closes when a later policy check or admission witnesses both profile endpoints above every authorization and envelope bound.

Only the endpoints stored in the profile authorize charge closure. Endpoint overrides can bound signatures but cannot close charges.

Environment variables and programmatic overlays do not change which endpoints authorize charge closure.

A schedule charge closes when both endpoints, above every authorization expiration, report its operation done or unset.

Intents without an authenticated purpose remain open. Calls whose authorization tree names `approve`, `increase_allowance` or `approve_for_all` retain their charges without closure by authorization expiry.

Reset refuses while an intent remains open or retained. A closed and pruned intent does not block reset.

Timelock envelopes carry an exact maximum ledger before signing. The maximum ledger is exclusive.

Snapshots containing signed intents or intent links require version 9 or later. Total-budget intent legs require version 16 or later. Writes use at least version 18 and preserve every committed higher floor. Contract payment provenance requires version 19; explicit operation provenance requires version 20; explicit approval origin requires version 21; pair ownership and checked sequence release provenance require version 22; the home domain of an authenticated x402 payment requires version 23. Records missing required intent fields refuse as unreadable. Readers that cannot account for the format refuse current and prepared snapshots.

## Signer identity before key access

Protected signer checks apply on actual mainnet and protected Stellar Testnet in
both builds. Protected profiles refuse runtime environment-seed flags with
`validation.protected_secret_env_refused` before identity preflight, backend
initialization, or environment reads. A valid loaded pin and any required source
flags precede keyring initialization or device access. Runtime Ledger and keyring
CLI resolver stages read independent owner evidence and the identity record for
the persisted profile directory before opening a Ledger or reading the seed. Public
evidence reads are permitted; historical owner-entry buffers can contain legacy
secrets and are zeroized without rendering them. Record-key/pin and
expected-source/pin checks precede eager keyring seed access, and the derived key
is still checked afterward. The source passed to final signer construction must
match enrolled Agent or FeePayer evidence. These checks grant no write authority.
Protected-testnet binding is an operator ceremony in both builds.

Enrollment is an explicit operator ceremony. Signer enrollment derives and
persists one zeroizing environment snapshot. Repair validates the raw pin and
expected address before keyring initialization, classifies one stored identity
snapshot before seed access, and writes only a missing record after the seed
matches. Owner enrollment zeroizes historical existence-probe bytes, including
the owned string's spare capacity, on normal
and force paths. Enrollment does not establish an owner binding.
