# MPP internals

See [Mainnet configurations and scope](../getting-started.md#mainnet-configurations-and-scope)
for build configuration, admitted operations, and exclusions.

This page owns maintainer detail for the testnet sponsored Machine Payments
Protocol charge path. User behavior and host duties are documented in
[Agent payments with MPP](../agent-payments.md).

## Protocol and dependency pins

The implemented wire contract follows the released `@stellar/mpp` 0.7.1
HTTP/native-MCP challenge, credential, and receipt shapes. Stellar execution is
one SEP-41 token `transfer` authorization signed with the existing SEP-43
Ed25519 preimage machinery. The crate has no MPP SDK runtime dependency;
`MPP_TYPESCRIPT_SDK_PIN` records the `@stellar/mpp` 0.7.1 wire shapes it follows.

`stellar-agent-mpp` owns strict parsing and execution. It depends on core for
policy/approval/profile types, network for signer and keyring boundaries, and
SEP-43 for authorization signing. x402 and MPP both build the transfer with
`stellar_agent_network::sep41::build_sep41_transfer_invoke`, so their transfer
argument encoding cannot diverge.

The crate is publish tier 5. It is published after `stellar-agent-sep43`, before
the tier 7 MCP library and the tier 8 CLI. Validate the complete DAG with:

```bash
bash .github/scripts/publish-crates.sh --check
bash .github/scripts/test-publish-crates-check.sh
```

## Module ownership

| Module | Responsibility |
|---|---|
| `challenge` | Bounded HTTP auth-param and native MCP challenge selection; exact challenge echo. |
| `context` | HTTPS/MCP request normalization and domain-separated context digest. |
| `json` | Duplicate-member rejection and canonical JSON. |
| `policy` | One canonical `MppCharge` value leg. |
| `sponsored` | Zero-source prepare simulation, auth-entry inspection, signing, mandatory re-simulation, final envelope inspection. |
| `credential` | HTTP `Payment` or native MCP credential encoding. |
| `state` | Authorization fingerprint, record invariants, lifecycle graph. |
| `store` | Per-profile HMAC file, locking, atomic replace, replay lookup, and retention. |
| `service` | Shared CLI/MCP prepare, approval, commit, and delivery gates; policy-window booking and the charge, receipt, and settlement audit rows. |
| `receipt` | Strict trusted-host receipt parsing and digesting. |
| `reconcile` | Final RPC lookup and independent direct/fee-bump envelope and signature verification. |
| `error` | Stable, redacted error codes for the CLI and MCP adapters. |
| `limits` | Named limits for untrusted inputs and outputs. |

CLI adaptation is `crates/stellar-agent-cli/src/commands/mpp.rs`. MCP schemas and tools
are in `crates/stellar-agent-mcp/src/tools/mpp.rs`. Do not duplicate parser, policy,
fingerprint, signing, or state-machine logic in either binary.

## Supported flow

Prepare checks testnet before all side effects, parses and context-binds one
sponsored Stellar charge, constructs one neutral transfer invocation, simulates
with the all-zero transaction source, inspects exactly one payer address auth
entry, and evaluates the canonical value leg for prepare and then commit.
A denial or evaluation error stops preparation before the wallet opens MPP
state or the approval store.

The CLI and MCP check commit policy and approval before draining the audit
log or opening the signer. They close the approval store after that check.
`commit_authorization` checks the testnet passphrase first. It then verifies
the attestation for pending charges and ready charges with a nonce. It compares
the displayed transport, authority, target and simulated fee with the prepared
charge. An invalid approval returns `mpp.approval_invalid`. Only a ready charge
without a nonce can proceed without an entry if current policy allows it.

Verification leaves the record unchanged. Under the state lock the claim compares
the nonce, fingerprint and artifact hash with the checked charge and checks
the remaining challenge lifetime. A change returns `mpp.state_unavailable`.
Insufficient lifetime returns `mpp.challenge_expired`. A pending charge passes
through `ready` to `authorizing` in one update.

Before the claim, commit checks the remaining lifetime and then reads the latest
ledger. An expired challenge sends no request. A failed read returns
`mpp.simulation_failed`, claims nothing and books nothing. In each MPP read and
simulation an HTTP 401 or 403 answer keeps `network.rpc_credential_refused`
(`MppError::from_read`).

The approval store is closed during the ledger read, so the owner can still
reject the charge. After the read, commit opens the store and verifies the
approval a second time. The second check, the claim and the lifetime of the
signature use one time: the start time plus the seconds the read took. The
policy gate and the key store calls before `commit_with_audit` can wait, for
example for a person, so the start time is read after them. The CLI reads the
clock directly before `commit_with_audit`. The MCP tool uses the clock reading
at which `commit_envelope_and_verify_nonce` records the nonce, because that call
reads the key store too. It also reads the clock directly before that call, so a
nonce that expired during a wait is refused without a read of its key. A clock
that cannot be read spends no nonce. The checks
before it keep the time from the start of the commit.

Over MCP the nonce ends no later than its challenge, so `nonce.expired` comes
first: a commit after the end of both returns it at the first check and after a
wait alike. It means that the caller prepares again. `mpp.challenge_expired`
means that the challenge has less than `MIN_CHALLENGE_LIFETIME_SECS` left, also
when it comes that close to its expiry during the read. A rejected or expired
approval returns `mpp.approval_invalid`. A store that another process holds, or
that cannot be read, returns `mpp.state_unavailable`. Each of these leaves the
charge unclaimed.

The claim spends the approval under the same store lock, before the policy
books the charge. The `Consumed` entry holds the approval's subject digest with
the outcome `unknown`, because nothing is signed yet. The store then closes, so
no request runs under its lock. An approval that cannot be saved as spent ends
the charge as `failed` with `mpp.state_unavailable`, and its withheld row records
`approval_spend`. A policy refusal after the claim leaves the approval spent.

The signature counts its lifetime from the later of the ledger read before the
claim and the ledger of the preparation.
The lifetime is at most `MAX_CHALLENGE_LIFETIME_SECS`, also when the clock was
set back after the preparation.

The payer key loads at the signing call, after the last check of the approval.
An approval that ends while that key store call waits does not stop the charge.
The wait does not extend the signature, because its last ledger is already set.

Commit records policy usage, opens the payer key, signs the authorization,
re-simulates and checks the final envelope. It stores only the credential digest,
appends the audit event, persists `authorized` and returns the credential once.

The configured RPC observes signed authorization during re-simulation and is a
trusted endpoint. Simulation responses expose encoded authorization entries,
result values, and transaction data; the wallet decodes those fields with
`untrusted_decode_limits(encoded.len())`, bounding depth to 500 and length to
the encoded input size.

Reconciliation reads `getTransaction` raw through the wallet's
`StellarRpcClient::get_transaction_raw`. Status and ledger are taken as
received, and the wallet decodes the envelope itself with
`untrusted_decode_limits(encoded.len())`, bounding depth to 500 and length to
the encoded input size. An envelope that does not decode is refused as
`mpp.reconciliation_unavailable`. The result meta is never decoded, so an
answer whose meta the wallet's XDR cannot decode still reconciles.

The wallet computes the hash of the returned envelope and compares it with the
requested hash. For a fee bump, the hash of the outer or of the inner
transaction fits. The payment entry must carry the nonce of the prepared charge.
The reference of a recorded receipt is compared under the state lock, so a
receipt that arrives during the request counts. Each mismatch returns
`mpp.reconciliation_unavailable` and records nothing. A missing ledger and
ledger 0 do the same.

The outcome `failed` speaks about the named transaction, not about the charge. A
failed transaction does not use up the nonce of the signed entry. The server can
settle the same charge with another transaction until the signature expires.
A verified settlement therefore replaces a verified failure. The record becomes
`settled` and keeps the failure as `superseded_failure`, which the status shows.
A charge that failed before it was signed has no verified failure and stays
`failed`. A receipt still binds the charge to its own transaction. A failure
after a settlement, and a second failure in another ledger, return
`mpp.receipt_conflict`. Older binaries drop `superseded_failure` on their next
write.

Of the typed calls the wallet makes through `stellar-rpc-client 30.0.0`, only
`sendTransaction` decodes XDR inside the client, for its error result, bounded
in depth to 500 with no length bound. The test at
`crates/stellar-agent-mpp/tests/rpc_decode_boundary.rs` holds the inventory of
the wallet's `getTransaction` decode sites and of that remaining client-side
decode in the pinned version, and fails when the locked version changes, so a
bump reinspects them.

## Fingerprints and approval binding

`authorization_fingerprint` is SHA-256 over the versioned domain plus
length-prefixed profile name, network-passphrase digest, payer, normalized
context digest, exact challenge digest, method, intent, sponsored-pull mode,
canonical amount, token contract, recipient, and stored expiry. The opaque
authorization ID contains a prefix of this digest; the full digest remains in
authenticated state.

Replay matching uses SHA-256 over `stellar-agent-mpp-challenge:v1\0` and the
length-prefixed payer, request-context digest, and exact challenge digest.
These values come from the stored prepared charge. The challenge digest covers
the challenge's own `expires`; the expiry a record stores is not an input.
The store prefers a live `prepared`, `approval_pending`, or `ready` match;
otherwise it returns the most recently created match. Consumed matches refuse
insertion. Repeated prepare reuses the stored authorization and pending approval.

`MppChargeSimulated` binds the full authorization fingerprint and prepared
artifact hash. The entry also stores three digests: the request context, the
network passphrase, and the exact challenge. Every surface uses them to check
the displayed profile, payer, amount, token, recipient, and expiry against the
fingerprint. Approval of an entry without them fails with `approval.entry_inconsistent`.
The operator-visible terms are profile, network, payer, transport,
authority, target, amount, token, recipient, challenge expiry, and simulated fee.
Its attestation covers the SHA-256 of the domain `stellar-agent-mpp-approval:v1\0`,
the authorization fingerprint, and the prepared artifact hash. It also carries
the normal approval nonce and process-identity binding. Its lifetime is capped at five minutes and by the
challenge expiry. The `approve list` output and the local and
remote inbox pages redact payer and recipient. The `approve --id` prompt prints
both in full, with the token contract. No approval view renders XDR,
credentials, challenge bodies, or raw context parameters.

## Durable state

The per-profile file is below the canonical data root in `mpp/`; its filename is
the hex SHA-256 of the profile name plus `.state`. A dedicated 32-byte HMAC key occupies keyring
service `stellar-agent-mpp-state-<profile>`, account `default`. The monotonic
committed counter occupies the same service, account `default-generation`.
The intent counter occupies `default-generation-intent` and records the highest
generation assigned to authenticated bytes. Both counters are trusted
independently of the state file. Version 2 JSON includes a `generation` and is
prefixed by HMAC-SHA256 over a domain and body.

`open_for_prepare` provisions generation zero and a state key under the store
lock for a new profile. Only a proven absent key may be minted; keyring access
errors refuse. `open_for_read` returns `Ok(None)` when the key and state file are
provably absent and no advanced counter exists. A minted key with counter zero
and no file is a valid empty store. An interruption before the first write
can leave this state. Missing files with an advanced counter refuse even when
the state key is also missing.

Every read checks non-symlink regular-file shape, size, HMAC in constant time,
schema version, equality with the keyring generation, record count,
reconstructed prepared-artifact semantics, lifecycle invariants, and uniqueness
of authorization IDs, fingerprints, and approval nonces. When the counter is
proven absent by the keyring, opening adopts a verifying snapshot under the
store lock. It records `mpp_state_adopted` with the profile and generation before
anchoring. Only version 1, which has no generation, is adopted; it is rewritten
as version 2 at generation one with all records preserved. An adoption
interrupted at intent one before publication leaves the version 1 file,
and the next open adopts at generation two, above that reservation. If this
resumed adoption stops before publication, opening refuses: intent two cannot
be told apart from anchor removal. Move the state file out of the MPP state
directory and run the reset to discard.
A write that publishes while the committed counter is absent, an adoption or a
discarding reset, and stops before its commit leaves a version 2 file whose
generation equals the intent; the next open commits that generation through the
guarded commit. Every other store holds its committed counter before its first
version 2 snapshot, so any other version 2 file with an absent counter, or a
version 1 file beside any other intent, refuses as an invalid anchor.
Generation zero remains reserved for an unwritten store. A present counter, an
unverifiable file, or a keyring access error cannot trigger adoption. A state
key with neither counter nor file refuses the same way. The invalid-anchor
refusal names a discarding reset, the one recovery for these states.
Concurrent opens share the lock, and an anchored read emits no adoption row.

Mutation holds the sibling state lock across preparation, reservation,
publication, and commit. Its namespace is the canonical state path plus `.lock`.
The OS lock excludes separate open file descriptions or handles, including
other processes. Dropping the guard unlocks it; process exit releases the handle.

The guard retains its path and handle. Acquisition, atomic snapshot replacement,
and every counter write check that the path still names the held regular file.
Unix checks device and inode against no-follow metadata. Windows opens with
read and write sharing only, preventing deletion or renaming while held.
Windows also checks regular-file metadata and creation time through an opened
path, refusing inaccessible paths and reparse points.

Counter updates are guarded read-compare-writes. The keyring supplies ordinary
reads and writes; exclusion comes from the verified state lock. A reservation
chooses one plus the maximum committed counter and intent, with checked overflow.
It requires both counters to hold exactly the values observed during
preparation, and the proposed generation strictly exceeds each valid one.
Adoption requires an absent committed counter. Initialization writes zero only
while both counters remain absent; a counter that appears refuses with the
concurrent-update message, and a leftover intent refuses as an invalid anchor.

The write first runs the size and record checks of the next read. The limit of 8
MiB includes the HMAC tag. A snapshot that fails a check changes nothing. The
write then reserves the generation in the intent, syncs a temporary snapshot,
rechecks lock identity, atomically replaces the snapshot, and syncs its directory.
Commit verifies the authenticated publication, re-reads both counters, and
requires the exact expected committed value and an intent equal to its target.
Every counter write goes through one guarded setter. It checks lock identity
immediately before the keyring write and again after it. A path that changed in
between refuses with a message saying the update is not confirmed, and the store
logs it at warn level. Outside the limit below, neither counter decreases, an
equal competing target never counts as success, and a losing writer returns the
concurrent-update message without replacing the winning snapshot. Failure
before publication in an ordinary mutation keeps acknowledged records readable
and prevents reuse of the reserved generation.

A read rejects a snapshot below the committed counter before record lookup.
Equality requires valid format, HMAC, and records. A higher snapshot requires
an exact matching intent and completes through the same guarded commit checks.
A missing file reads as empty only at committed generation zero.

On Unix, three windows remain after the final identity check. Each needs an
actor with write access to the state directory who replaces the lock path with
timing inside the window, which lets a second writer take the lock. Windows
denies deleting or renaming the held lock path, so none of the windows exists
there.

- Between the identity check before a counter write and the keyring write, the
  stale writer's value can overwrite a newer one. A lowered committed counter
  lets a restored older snapshot pass reads, which loses the replay records
  written after it. The check after the write reports the update as not
  confirmed but cannot undo it.
- Between the identity check before the atomic replacement and the rename, the
  stale writer's snapshot can overwrite a newer committed one. Reads then refuse
  it as rolled back, and a reset carries it and reports a stale carry, because it
  sits below the committed counter. The newer writer's replay records are lost.
- Between the identity check before a state-key rotation and the rotation, the
  stale writer can replace the key. This covers the discarding reset and the
  key mint on first open. The newer writer's snapshot survives as bytes but no
  longer authenticates, so every open refuses, and only a discarding reset
  recovers. The newer writer's replay records are lost.

Deletion or generation mismatch returns `mpp.state_unavailable` with a message
identifying the state as rolled back and naming `profile reset-mpp-state`.

`stellar-agent profile reset-mpp-state <NAME> --acknowledge --reason <REASON>`
recovers refused state. Under the store lock it reads the state, then writes
`mpp_state_reset` with the profile, discarded generation, carried generation,
stale flag, and bounded reason, and only then mutates. An inaccessible counter
refuses before the audit row. A carry needs a valid committed counter and an
intent that is absent or valid, because only they bound the generations the
retained key sealed. A file that authenticates beside an absent or malformed
committed counter, or a malformed intent, therefore refuses before the audit
row. That refusal names the one recovery, a discarding reset: move the state
file out of the MPP state directory and rerun the reset. An absent or malformed
committed counter is recorded as a null discarded generation. The row omits the
carried generation when the reset discards, and the stale flag when it is false.

The reset discards only when no snapshot can authenticate: the state key is
missing, malformed, or equal to an owner public key, or the file is missing, a
symlink, oversized, or fails its HMAC, parse, or record checks. A keyring access
error, an I/O error, or a state path that is not a regular file refuses the
reset before its audit row, and nothing changes.

When the state key authenticates the file, reset keeps every record and the
prune watermark. It closes `prepared`, `approval_pending`, and `ready` records
as `expired_unresolved`, with an update time at least as recent as their last
update. All other statuses survive. Reset publishes the carried history above
the maximum committed counter, intent, and authenticated snapshot generation
through the guarded write path. Both counters retain their high-water marks.
The state key stays unchanged, and older snapshots fall below the committed
counter. Existing handles can read the carried history. Retrying a partial reset carries
authenticated history again.

The carried snapshot is the one on disk. The committed counter moves only after
its snapshot is in place, so any file below the counter has lost records. The
reset still carries that file, reports `stale_carry`, and raises the watermark
to the reset time plus the 360-second challenge lifetime cap. A record written
after the carried snapshot belongs to a challenge prepared before the reset.
Admission holds that challenge's own expiry within the cap of its prepare, so
the challenge refuses with `mpp.challenge_expired` while it can still be live.
A challenge with a later expiry is a different challenge.

When no snapshot authenticates, reset rotates the state key and retains every
valid counter. Guarded atomic replacement publishes an empty snapshot strictly
above their maximum with the same raised watermark, then syncs the directory.
An absent or malformed counter does not block this path: the guarded writes
replace it while it holds exactly the observed value. Malformed values include
non-UTF-8 bytes, which the comparisons retain exactly. The fresh key leaves no
earlier snapshot that authenticates.

A discard interrupted after key rotation and before publication leaves no
snapshot that authenticates under the new key. Opening refuses; rerunning the
reset completes the discard.
A discard under a malformed committed counter interrupted after publication
refuses on open with the anchor error. Reset refuses the authenticated carry.
Move the state file out of the MPP state directory and rerun the reset to
discard. With an absent or valid committed counter, a publication whose intent
names the snapshot completes on open through the guarded commit.

A discarding reset removes every replay marker; a settled charge loses its settled
status. The fresh key invalidates snapshots of discarded history, and
profile handles check their cached key against the keyring before reading or
writing. The result reports `carried_records`, `carried_generation`,
`stale_carry`, `discarded_generation`, and a one-line `warnings` entry for a
stale carry. Audit failures and keyring access failures reading either counter
refuse before mutation. The audit row records the request even when a later step
fails. There is no automatic reset on read failure.

The recovery verb is `profile reset-mpp-state`, and it never infers a
trusted counter from a state file. Outside the automatic adoption and
publication completion cases above, a missing or malformed counter needs a
discarding reset, which loses replay history; no counter-repair verb exists.

Filesystem rollback cannot pass a read while the keyring remains trusted: every
read compares the snapshot generation with the committed counter. The reset
carries whichever snapshot authenticates under the retained key, so a same-user
rollback of the state file before a reset loses the records written after that
snapshot. The reset reports the carry as stale whenever the committed counter
proves the rollback. Access to the keyring, which also holds the HMAC key, is
outside this boundary; a filesystem-backed keyring needs independent protection
from state-file rollback.

The store never persists a credential, signature output, raw receipt, or exact
transaction hash. It retains only the prepared unsigned artifact needed for one
commit and post-event digests.

## Lifecycle

```text
prepared -> approval_pending -> ready -> authorizing -> delivery_pending -> authorized
prepared ----------------------> ready
ready -> approval_pending                 (either rule requires approval)
authorized -> receipt_observed
authorized|receipt_observed -> expired_unresolved
prepared|approval_pending|ready -> expired_unresolved
authorizing -> refused|failed|indeterminate
delivery_pending -> authorized_withheld
authorizing (expired) -> indeterminate
delivery_pending (expired) -> authorized_withheld
```

A verified ledger result takes its own steps:

```text
authorizing|delivery_pending|authorized|receipt_observed -> settled|failed
authorized_withheld|indeterminate -> settled|failed
expired_unresolved -> settled|failed      (only with a credential digest)
failed -> settled                         (a settlement replaces a verified ledger failure)
```

`AuthorizationRecord::record_ledger_result` alone decides these steps. In each of
these states a signature of the charge can exist outside the wallet. The other
states refuse with `mpp.authorization_replayed`, because nothing was signed. A
charge that was `indeterminate` without a credential digest stays without one
when it settles. A result that arrives while a commit runs closes the record. The
commit then returns `mpp.authorization_replayed` and no credential, and the budget
and the approval stay used.

CLI and MCP preparation record a pending approval if either
`stellar_mpp_charge_prepare` or `stellar_mpp_charge_commit` requires one
and both checks succeed. The approval's lifetime stays
bounded by the challenge expiry. Commit re-evaluates its own tool name against
current state and can still deny an approved request. An exhausted cap returns
`policy.deny.per_period_cap_exceeded`. The loaded policy document stays fixed
for the server's lifetime.

Terminal states are `settled`, `failed`, `refused`, `expired_unresolved`,
`authorized_withheld`, and `indeterminate`. No terminal state signs again. Only a
verified ledger result leaves one.

A process that ends after the claim leaves the charge `authorizing` or
`delivery_pending`. Its signature cannot be used after the challenge expires.
`AuthorizationRecord::expired_status` names the status that an expired charge
gets, also for these two. Status shows it without mutating state. Explicit
audited prune persists it, and then the spent approval of the charge can be
collected. Prune removes terminal records only after 30 days; it never removes
`indeterminate`. Prune retains the largest removed expiry as `pruned_through`. A challenge with no identity match and an expiry at
or below this watermark refuses with `mpp.challenge_expired`, and the refusal
names the replay horizon and asks for a fresh challenge. An advanced prune clock
alone does not raise the watermark past the removed records' own expiries. A
reset that discards history or carries a stale snapshot raises it to the reset
time plus the challenge lifetime cap.

The watermark is an additive version 2 field, omitted when zero. Older binaries
ignore it and drop it on their next write. Admission requires an `expires` at
most six minutes past the prepare and never defaults or clips it, so a
challenge's expiry is fixed and a pruned challenge stays refused. Under a
correct clock admission already refuses an expired challenge, so on the prune
route this watermark covers a host clock that stepped back. A payee can issue
a fresh challenge at any time.

A failure after signer access begins and before `delivery_pending` is stored
becomes `indeterminate`, a credential encoding failure included. A final-gate
failure after `delivery_pending` becomes `authorized_withheld`. Policy accounting ambiguity is also conservative:
budget is treated as consumed and signing does not proceed. A typed policy
refusal writes no window usage: the authorization becomes `refused`, and its
withheld row records `policy_refusal` with the budget unconsumed. A failed
approval spend records `approval_spend` without key access and with the budget
unconsumed. When the
refusal itself cannot be persisted, the authorization stays `authorizing` until
a prune after its expiry, the withheld row records `policy_refusal_persist_failed` with the budget
unconsumed, and the refusal is returned. Every failure after the claim reports
one withheld charge. It carries the record its terminal transition returns, or
the record in hand when that transition fails. The failed transition is logged
with its stage and code, and the first error stays the answer.
`BeforeSignError` distinguishes these outcomes at the accounting callback.

A failure inside the sponsored commit records the side of the signed
re-simulation send it came from, in the withheld row's `failure_stage`:

| Stage | Where the error arose | `key_access_began` |
|---|---|---|
| `pre_signing` | before the sign call | `false` |
| `signing` | from the sign call to just before the send | `true` |
| `resimulation` | at or after the send, a transport error included | `true` |

`resimulation` means the signed entry reached, or may have reached, the
configured RPC. `pre_signing` means the signing key was not used: the lazy
signer handle answers `public_key()` from cached bytes. Every stage still marks
the record `indeterminate`, so a `pre_signing` row can sit beside an
`indeterminate` record. The record state is conservative; the row says what
happened.

## Audit and redaction

The four typed charge events are `mpp_charge_authorized`,
`mpp_authorization_withheld`, `mpp_receipt_observed`, and
`mpp_settlement_reconciled`. State adoption and reset write `mpp_state_adopted`
and `mpp_state_reset`. Authorization audit append is a mandatory delivery
gate. Withheld audit is best-effort after the primary failure: the primary
error is returned unchanged, and a withheld row that cannot be written is
logged at `error` with its code. A withheld row records the policy's decision on
the charge, not the withholding: `allow` when a later step failed. At the stages
`policy_refusal` and `policy_refusal_persist_failed` the policy refused the
charge, and the row records `{"deny": "<code>"}` with the refusal's code, or the
stage when the refusal has none. Receipt and
reconciliation events state observation provenance but never conflate it with
settlement. Explicit pruning emits a normal tool-invocation row carrying only
the bounded reason SHA-256.

Never place raw challenges, request bodies, credentials, receipts, prepared or
signed XDR, signatures, full transaction hashes, key values, or sensitive URLs
in `Debug`, errors, logs, metrics, snapshots, or audit fields. The operator-
facing approval summary and prepare preview display the HTTP
target as origin plus path only; the query and fragment are stripped for
display while the full canonical resource stays bound in the context digest
and the authorization fingerprint.

Two transport-boundary properties are deliberate:

- The decoded-request bound (16 KiB) is enforced directly on the native MCP
  transport. An HTTP challenge is additionally bounded by the 16 KiB header
  field limit, whose base64url capacity (~12 KiB decoded) is tighter; the
  HTTP-side decode check remains as defense-in-depth.
- Duplicate JSON members are rejected on the HTTP wire, where the wallet is
  the first parser. On the native MCP transport the challenge objects arrive
  through the host's JSON parser, so duplicate members are resolved (last
  wins) before the wallet sees them; the challenge digest binds the value the
  wallet actually validated.

## Fixtures and tests

Offline deterministic RPC and signer fixtures exercise prepare, commit,
re-simulation, direct and fee-bump reconciliation without network access.
Parser property tests cover auth-param ordering, canonical digest input, and the
closed state graph. Run:

```bash
cargo test -p stellar-agent-mpp
cargo test -p stellar-agent-core
cargo test -p stellar-agent-approval-ui
cargo test -p stellar-agent-approval-remote
cargo test -p stellar-agent-cli
cargo test -p stellar-agent-mcp
```

When a released SDK fixture changes, record the exact package and runtime pin,
regenerate only the synthetic challenge/credential/receipt vectors, and prove
the old vector either remains compatible or is deliberately rejected. Never
copy secrets or live merchant data into fixtures.

The feature-gated live suite must not self-skip: it runs the released TypeScript
server, uses the production wallet orchestration, submits on testnet, verifies
the recipient delta, records the receipt, and reconciles the final transaction.
The serialized acceptance driver owns registration and reports any skip marker.

## Review focus

Apply the general [review checklist](review-checklist.md), then verify:

- all mainnet paths fail before state, RPC, keyring, and signing;
- prepare has no signer capability and commit accepts no replacement terms;
- every post-claim failure has an unambiguous no-retry state;
- value effects are identical at policy preview, accounting, and audit;
- no credential can be returned twice, including concurrent CLI/MCP commits;
- host receipt observation remains independent from verified ledger outcome;
- all public docs and skill references retain the testnet, sponsored-pull,
  G-account, and credential-only boundary; and
- MPP remains absent from toolset routing.
