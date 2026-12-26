# Agent payments with MPP

See [Mainnet configurations and scope](getting-started.md#mainnet-configurations-and-scope)
for build configuration, admitted operations, and exclusions.

The wallet implements a narrow Machine Payments Protocol (MPP) payer flow for
sponsored Stellar charges. This feature is testnet-only and credential-only:
the wallet validates a challenge, prepares and signs the payer authorization,
and returns a credential to a trusted host. It never sends the paid HTTP or MCP
request and never submits the sponsored transaction itself.

## Supported boundary

| Dimension | Supported |
|---|---|
| Network | `stellar:testnet` only |
| Payer | One classic G-account from the active profile |
| Intent and method | `charge` with `method="stellar"` |
| Settlement shape | Sponsored pull; the server pays fees and submits |
| Transport | HTTP `Payment` authentication or native MCP payment metadata |
| Credential | One SEP-41 transfer in a sponsored Soroban transaction |
| Policy | Existing V1 value policy and dedicated operator approval |
| Observation | Trusted-host receipt plus independent RPC reconciliation |

Mainnet, unsponsored transactions, push payments, smart-account payers,
automatic transport retries, channel settlement, and toolset routing are not
implemented. Every MPP entry point rejects a mainnet profile before RPC, state,
keyring, or signer access. CLI `mpp charge authorize`, the four MPP write
tools and the library function `commit_with_audit` return
`network.mainnet_write_forbidden`. Other `mpp` commands, the status tool and
the other MPP library functions return `mpp.network_forbidden`.
On protected testnet, charge authorization, the four write tools and
`commit_with_audit` return `profile.protected_writes_unavailable`. CLI receipt
recording, reconciliation, pruning and `profile reset-mpp-state` remain available even while halted.

MPP is separate from the wallet's x402 v2 support. x402 accepts an x402
`PaymentRequirements` object and returns a `PAYMENT-SIGNATURE`. MPP accepts a
Payment challenge bound to the request context and returns an HTTP or native MCP
Payment credential. Neither path sends the merchant request.

The classic payment tools are separate from both. You can pay a G, M or C
address. A C address receives XLM or a classic issued asset. A memo with a C
address, and any W address, is refused. The refusal codes are in
[CLI reference: pay](cli-reference/stellar-ops.md#stellar-agent-pay-destination-amount-asset-flags)
and [MCP: payments and accounts](mcp.md#payments-and-accounts).

## Request binding

The host must give the wallet both the challenge and the exact request context.
For HTTP, the context contains the HTTPS origin, method, canonical absolute
resource URL, and optional content and idempotency-key digests. For native MCP,
it contains the server identity, operation kind, target, and the SHA-256 digest
of whether parameters were absent or of their canonical JSON value.

An HTTP CLI input has this shape:

```json
{
  "transport": "http",
  "www_authenticate": [
    "Payment id=\"order-7\", realm=\"merchant.example\", method=\"stellar\", intent=\"charge\", request=<base64url-json>, expires=\"<rfc3339-time>\""
  ],
  "selected_challenge_id": "order-7",
  "context": {
    "origin": "https://merchant.example",
    "http_method": "POST",
    "canonical_resource": "https://merchant.example/checkout",
    "content_digest": null,
    "idempotency_key_hash": null
  }
}
```

Input is strict and bounded. Unknown members of `context`, duplicate JSON
members or auth parameters, ambiguous supported challenges, non-canonical
amounts, invalid addresses, cross-origin resources, unsupported modes,
challenges without an `expires`, challenges that expire more than six minutes
ahead, and expired or near-expiry challenges fail before signing. The wallet
ignores unknown fields in the request of a challenge and keeps them unchanged
in the credential. A challenge without `expires`, or expiring more than six
minutes ahead, refuses with `mpp.challenge_invalid`. A challenge with under 30
seconds left refuses with `mpp.challenge_expired`. A `content_digest` is
`sha-256=` and the padded standard base64 of the 32-byte SHA-256 digest; any
other value refuses with `mpp.challenge_mismatch`. Examples use synthetic
account values; obtain real testnet terms from the server challenge.

## CLI workflow

Authorize from exactly one bounded regular file or stdin:

```bash
stellar-agent mpp charge authorize --profile default --input-file challenge.json
stellar-agent mpp charge authorize --profile default --input-stdin < challenge.json
```

If policy allows, this command prepares, atomically claims, signs, re-simulates,
audits, and returns one credential. After simulation, the CLI can query the
profile's stored RPC endpoints and record the expiry of a smart-account
intent even if policy refuses the charge. Before opening MPP state, the CLI checks
the prepare rule and then the commit rule. A denial or evaluation failure
stops preparation. If either rule requires consent and neither refuses,
the CLI creates pending approval and returns `mpp.approval_required`,
an authorization ID, and an approval ID. A policy denial returns
`mpp.approval_invalid`. Its message says operator policy denied the
authorization. A spending-window or total-budget refusal at commit keeps its
own `policy.deny.*` or `policy.total_epoch_*` code.

The operator reviews and approves a pending request through the normal
`approve` command or approval inbox; then resume only the stored authorization:

```bash
stellar-agent approve --id <approval-id> --profile <name>
stellar-agent mpp charge authorize --profile default --approval-id <approval-id>
```

The resume command accepts no replacement challenge or context. A credential is
returned at most once. If delivery is interrupted or the result is lost, query
status and reconcile; never retry commit or create a fallback payment.

```bash
stellar-agent mpp authorization status --profile default --authorization-id <authorization-id>
stellar-agent mpp receipt record --profile default --authorization-id <authorization-id> \
  --transport http --receipt-file receipt.txt
printf '%s' '<lowercase-transaction-hash>' | \
  stellar-agent mpp settlement reconcile --profile default \
    --authorization-id <authorization-id> --reference-stdin
```

State maintenance is explicit and audited. It closes expired charges, also one
that a stopped process left in `authorizing` or `delivery_pending`. After that,
`approve gc` can collect the spent approval of the charge. It retains live replay
markers and all indeterminate records, and removes only expired terminal records
after the 30-day retention window:

```bash
printf '%s' 'scheduled retention cleanup' | \
  stellar-agent mpp state prune --profile default --reason-stdin
```

`mpp state prune` requires `--profile <NAME>`; it has no environment or
`default` fallback.
Select exactly one reason source: `--reason-stdin` or `--reason-file <PATH>`.
The reason must contain 1 to 4096 bytes. A reason that is empty or holds only
white space refuses with `validation.empty_input`, and a longer one with
`mpp.input_too_large`. A reason file must be a regular file. A missing or
unreadable file, or a symlink, refuses with `mpp.input_unreadable`. For a file-based reason:

```bash
stellar-agent mpp state prune --profile default --reason-file reason.txt
```

All commands return the standard JSON envelope and exit `0` only for
`{"ok":true}`. Credential-bearing output is sensitive; do not place it in logs,
shell history, telemetry, or an untrusted agent transcript.

## MCP workflow

The MCP server exposes five tools. They are available only on the full wallet
server, never through installed toolsets.

| Tool | Arguments | Result and role |
|---|---|---|
| `stellar_mpp_charge_prepare` | `profile`, tagged `challenge` | Validates, simulates, evaluates policy, persists exact terms, and returns a preview plus commit nonce. Never signs. |
| `stellar_mpp_charge_commit` | `authorization_id`, `nonce`, `expires_at_unix_ms` (prepare's `nonce_expires_at_unix_ms`) | Reloads stored terms, verifies approval and policy, signs once, re-simulates, audits, and returns one credential. |
| `stellar_mpp_record_receipt` | `authorization_id`, tagged `receipt` | Records a trusted-host observation. It does not prove settlement. An audit error with `state_stored` means that the receipt is stored. |
| `stellar_mpp_reconcile_transaction` | `authorization_id`, `transaction_hash` | Queries RPC and independently verifies the exact final direct or fee-bump transaction and payer signature. An audit error with `state_stored` means that the outcome is stored. |
| `stellar_mpp_authorization_status` | `authorization_id` | Returns redacted lifecycle, policy-accounting, receipt-observation, and ledger-outcome state. |

The commit schema deliberately has no amount, asset, recipient, payer, challenge,
or context fields. Terms cannot be replaced between prepare and commit. The
receipt and transaction hash remain required inputs at their respective tools;
the durable state retains only their digests.

The commit nonce is valid for 120 seconds, or until the challenge expires if
that is sooner. A commit before the operator approves returns
`mpp.approval_invalid` and leaves the nonce usable, so repeat the commit with it
after the approval. If the approval takes longer than the nonce lives, prepare
the same challenge again. The answer names the same authorization with a new
nonce, and the approval stands.

The commit records its nonce directly before it claims the authorization. From
then on the same nonce returns `nonce.replayed`, or the code of an earlier check
such as `mpp.authorization_replayed` after a success.

A nonce that expires before the commit records it returns `nonce.expired`, and
nothing is signed. The nonce never outlives its challenge, so this code comes
first when both have ended. It means that you prepare again.
`mpp.challenge_expired` means that the challenge has too little time left for a
commit, less than 30 seconds. Ask the service for a new challenge.

## Credential delivery

The CLI and MCP results carry the credential in a `credential` member, tagged
by `transport`. With `"transport": "http"`, its `authorization` member holds a
value beginning with `Payment`. Use it as the exact `Authorization` field value
on the request that was bound during prepare. With `"transport": "mcp"`, its
nested `credential` member holds the `org.paymentauth/credential` object for
the bound operation. Do not translate a credential between transports.

The trusted host is responsible for all transport behavior:

- use HTTPS/TLS and the exact origin, method, resource, body digest, and
  idempotency binding supplied during prepare;
- keep credentials and receipts secret and out of logs;
- send the credential once and use an idempotency key where the server supports
  it;
- do not create a second payment after an ambiguous response;
- return the server receipt to the wallet; and
- use reconciliation when final ledger proof is needed.

The configured Stellar RPC sees the signed Soroban authorization during the
mandatory post-sign re-simulation. Operators must choose an RPC endpoint they
trust with that visibility.

## Authorization, receipt, and settlement

These are three separate facts:

1. **Authorized** means the wallet consumed policy budget, signed once, passed
   re-simulation and audit, and attempted one-shot credential delivery. Budget
   remains consumed even if no receipt or settlement follows.
2. **Receipt observed** means a trusted host reported a syntactically valid
   successful receipt correlated to the authorization. It is not ledger proof.
3. **Settled or failed** means RPC reconciliation found a final transaction and
   verified its hash, envelope, exact transfer invocation, payer authorization,
   signature, and ledger outcome. For a fee bump, pass the hash of the outer or
   of the inner transaction. `failed` speaks about the transaction you named, not
   about the charge. A failed transaction does not use up the nonce of the signed
   entry. The server can settle the same charge with another transaction until
   the signature expires. Reconcile that transaction too: its settlement
   replaces the failure. The status then reads `settled` and keeps the failure
   as `superseded_failure`.

`authorized_withheld` and `indeterminate` are no-fallback states. The former
means a credential was constructed but a final delivery gate failed; the latter
means key access or accounting may have begun and safe replay cannot be proven.
The status also shows them after the expiry of a charge whose commit was
interrupted.
In both cases, inspect status and audit records and reconcile any known
transaction. Never sign again for the same charge.

Reconciliation stores a verified result for each charge that the wallet may have
signed. That includes `authorized_withheld` and `indeterminate`, and a signed
charge that `mpp state prune` closed as `expired_unresolved`. The status then
reads `settled` or `failed`. A charge that was never signed takes no result and
returns `mpp.authorization_replayed` with the message "this MPP charge was never
signed". A result that contradicts the stored one returns `mpp.receipt_conflict`.

Profile refusals include `network.mainnet_write_forbidden` and
`profile.protected_writes_unavailable`. MPP errors include `mpp.challenge_invalid`,
`mpp.challenge_ambiguous`, `mpp.challenge_mismatch`, `mpp.challenge_expired`,
`mpp.unsupported_method`, `mpp.unsupported_intent`, `mpp.unsupported_mode`,
`mpp.input_too_large`, `mpp.input_unreadable`, `mpp.approval_required`, `mpp.approval_invalid`,
`mpp.network_forbidden`, `mpp.authorization_not_found`,
`mpp.authorization_replayed`, `mpp.authorization_indeterminate`,
`mpp.state_unavailable`, `mpp.simulation_failed`, `mpp.signing_failed`,
`mpp.credential_too_large`, `mpp.receipt_invalid`, `mpp.receipt_conflict`, and
`mpp.reconciliation_unavailable`.

The commands and tools that read the ledger send the RPC credential of the
profile. A missing credential refuses with `auth.keyring_not_found`, and an
unusable one with `network.rpc_credential_refused`, before any request. An
endpoint that answers HTTP 401 or 403 refuses with
`network.rpc_credential_refused` too. This can happen after the signature, so
check the authorization status before you retry.

Approval surfaces report `approval.entry_inconsistent` when the displayed
terms fail the fingerprint check. A charge with an approval nonce requires a
live, matching attestation at every commit attempt, even if its status is `ready`.
A missing, expired, rejected or replaced approval returns `mpp.approval_invalid`.
The same code covers a transport, authority, target or simulated fee that
differs from the prepared charge.

A commit spends its approval before it signs. `approve list` then shows the row
as `spent`, and `approve status` reports the state `consumed`. A rejection that arrives while the
commit reads the ledger still stops the charge with `mpp.approval_invalid`.

A commit reads the latest ledger before it claims the authorization. If that
read fails, the commit returns `mpp.simulation_failed`, or
`network.rpc_credential_refused` for HTTP 401 or 403. It books no budget and
leaves the authorization usable. Check the authorization status before you
retry, because a failed simulation after the claim returns the same codes and
leaves the charge `indeterminate`. Over MCP the nonce of that commit is spent,
so prepare the same challenge again.

The verbs that record an audit row before they return (charge commit, record
receipt, reconcile, prune) answer a problem with the audit log under its own
`audit.*` code instead. They answer with `audit.chain_key_unavailable` when the profile's
chain-root key is not acquirable. They answer with `audit.tip_anchor_mismatch` when the log no longer holds the chain tip its keyring-held anchor names, and with `audit.tip_anchor_missing` when the anchor is gone from a log that shows it was anchored. They answer with `audit.log_binding_changed` when the profile names a log path or audit key other than its recorded audit binding. Those name a different
thing to fix from the MPP state file, and each has its own recovery in
[Audit-log recovery](maintainers/audit-log-recovery.md).

Two of those are easy to confuse, and an agent should route on them
differently. `mpp.authorization_not_found` means no authorization matches the
identifier you supplied, including on a profile that has never prepared a
charge. This is a normal result. Correct the identifier or prepare a charge.

`mpp.state_unavailable` means the durable state, or a prerequisite of it,
exists and cannot be used. Its causes fall into two groups with different
remedies. Store causes (an unreadable or unverifiable store, an unreadable
state key over an existing store, a capacity ceiling) are
operator problems. Retrying will not clear them.
Two refusals are exceptions, and each has its own
message: a concurrent update says that the state changed during this update, and
a held lock says that the MPP state or the approval store is locked. After
either one refuses a commit, check the status of the authorization first. For a
live authorization that is not claimed, repeat the MCP commit with the same
nonce. A refusal before the commit records its nonce leaves it usable, for
example while `approve` holds the approval store. If the repeat returns
`nonce.replayed` or `nonce.expired`, prepare the same challenge again. Reconcile
every uncertain or withheld outcome without signing again.
The call cause is a malformed
identifier: the call was wrong, so correct it and retry. A malformed identifier
answers this way on every store state, including a profile with no MPP state,
so the answer never reveals whether a profile has one.

`wallet.clock_error` means the host clock cannot be read. Every MPP command and
tool reads it before it opens the store, and that refusal changes no MPP state.
`mpp charge authorize` and `stellar_mpp_charge_commit` read it again before they
sign. A refusal there signs nothing and leaves the charge and the commit nonce
usable. Correct the host clock and retry. If the MCP commit then returns
`nonce.expired`, prepare the same challenge again.

Verified version 1 MPP history, which carries no generation, is adopted once on
open, with an audit row naming the profile and generation. An invalid file or a
keyring access failure refuses. After adoption, deletion and stale snapshots
are detected against the trusted counter. An adoption interrupted at intent
one resumes at generation two. A publication under an absent committed counter
completes on open only when its intent names the authenticated snapshot.
A profile whose state key exists with neither a counter nor a state file
refuses with a missing anchor, and a discarding reset recovers it. Reset never
infers a counter from a state file.

With the headless keyring backend the committed and intent counters are kept
in a file on the same host. Anyone who can replace both that keyring file and
the MPP state file can restore older history, so protect the headless keyring
directory separately.
The same file holds the audit log's tip anchor, its re-anchor counter, the
audit binding, and the policy window state's key and generation counter.
Anyone who can write that file can restore older entries or delete one, which
needs no key material.

A refusal whose message says the authorization state is rolled back means its
file is missing or does not match the generation held in the keyring. The
recovery command is:

```sh
stellar-agent profile reset-mpp-state default --acknowledge --reason "state recovery"
```

Reset audits the request and keeps every record of the state file on disk when
that file authenticates. It closes charges not yet committed as
`expired_unresolved`; authorized, indeterminate, and settled statuses survive.
It keeps the state key and publishes the carried history above both counters.
The result includes `carried_records` and `carried_generation`.

The carried snapshot is the one on disk. If the state file was rolled back to
an older copy before the reset, the records written after that copy are lost.
When the generation counter proves such a rollback, the result sets
`stale_carry` and names it in `warnings`. Challenges those lost records answered
are refused while they can still be live: for six minutes after the reset, a
challenge expiring within that window returns `mpp.challenge_expired`. The
window holds for every challenge, because every admitted challenge expires
within six minutes of its prepare. A fresh challenge prepares once its expiry
lies past the window, so a payee's five-minute challenge prepares from about one
minute after the reset.

When no snapshot authenticates, reset discards every replay marker, rotates the
state key, and starts an empty store above both trusted generation counters,
with the same six-minute refusal window.
A charge settled before that reset loses its settled status. A keyring or file
access error refuses the reset and changes nothing; retry once the error
clears. A state file that authenticates while the committed counter is missing
or malformed, or the intent counter is malformed, cannot be carried: the reset
refuses and names the discarding reset. Move the state file out of the MPP
state directory under the data root and run the reset again; it then discards
every replay marker as above.
Reset requires a usable audit log and its key; it is never automatic.
Ordinary writes keep the committed snapshot readable before publication, or
complete on read when the published snapshot matches the intent counter.
Discarding resets and resumed adoptions have these recovery cases:

- A discard interrupted after key rotation and before publication leaves no
  snapshot that authenticates under the new key. Opening refuses; rerun the
  reset to discard.
- A discard under a malformed committed counter interrupted after publication
  refuses on open with the anchor error. Reset refuses the carry. Move the
  state file out of the MPP state directory and rerun the reset to discard.
- An adoption at generation two interrupted before publication refuses on
  open, because its intent cannot be told apart from anchor removal. Move the
  state file out of the MPP state directory and run the reset to discard.

Repeated prepare matches the exact challenge, payer, and request context,
independently of preparation time. Prune keeps the largest expiry it removes and
refuses a challenge expiring at or below it with `mpp.challenge_expired`. The
refusal names the replay horizon and asks for a fresh challenge. A challenge's
expiry never moves, so a pruned challenge stays refused; a payee can issue a
fresh challenge at any time.

`mpp state prune` on a profile with no MPP history succeeds with `pruned: 0`
and records the maintenance request in the audit log, the same as pruning a
store that holds no removable record. Like every audited verb it first needs
the profile's audit chain-root key (`stellar-agent profile rotate-audit-key
<profile>`); a profile without one refuses with
`audit.chain_key_unavailable`, because the row the operation must record is a
prerequisite it cannot meet.

### Failures after the state is stored

Recording a receipt and reconciling a transaction store the state first and then
write the audit row. If the row fails, the answer keeps the `audit.*` code, and
its `details` hold `state_stored: true` and the `authorization_id`. The state is
stored. Do not take the call for undone. When the audit log works again, repeat
the call:

- Receipt: the same receipt changes no state and writes the row, also after a
  settlement. Another receipt refuses with `mpp.receipt_conflict`. Then reconcile
  the transaction.
- Reconciliation: `stellar_mpp_authorization_status` or
  `stellar-agent mpp authorization status` shows the stored outcome. The repeat
  asks the RPC server again. The same outcome and ledger change no state and
  write the row. If the server no longer holds the transaction, the repeat
  answers `mpp.reconciliation_unavailable`, and the stored outcome stays.

If the failed write reached the log file, the repeat adds a second row.
