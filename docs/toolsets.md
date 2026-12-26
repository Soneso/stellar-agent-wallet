# Agent toolsets

An agent toolset is a signed, installable package that declares a narrow set of
wallet capabilities for an AI agent. The wallet treats a toolset as data: a
`TOOLSET.md` manifest plus a capability declaration. It never executes toolset-supplied
code. A toolset narrows what the toolset dispatcher (`stellar_toolset_invoke`)
routes; it does not narrow the native tools the same MCP server registers, which an
agent connected to that server can call directly.

> This capability-isolation feature is the opposite of the
> [agent knowledge skill](../skills/) (`skills/stellar-agent-wallet/`), which
> *teaches* an agent how to operate the wallet and is loaded by an agentskills.io
> runtime. The feature on this page *narrows* what the toolset dispatcher routes
> for an agent; the knowledge skill *teaches* the agent. The knowledge skill uses its own `SKILL.md` file;
> a toolset uses a `TOOLSET.md` manifest in the same frontmatter-plus-body format.

This page is for a developer packaging or running signed toolsets. Two runnable
examples are in [`examples/toolsets/`](../examples/toolsets/). For the policy
engine, approval spine, and audit log that sit underneath toolset dispatch, see
[concepts.md](concepts.md). For the operator-side `approve` flow, see
[cli-reference/profile-and-governance.md](cli-reference/profile-and-governance.md).
For the MCP server surface, see [mcp.md](mcp.md).

## What a toolset is

A toolset is a directory named `<package>` containing a `TOOLSET.md` file in the
agentskills format: YAML frontmatter followed by a Markdown body of instructions.
The wallet-specific part is a capability manifest carried in a `metadata` key.

```text
---
name: balance-reporter
description: Reports the agent account balance on request.
license: Apache-2.0
allowed-tools: stellar_balances
metadata:
  stellar-agent-capabilities: read-balance
---

# balance-reporter

Body with the toolset's instructions.
```

Frontmatter fields read by the parser:

| Field | Rule |
|---|---|
| `name` | Required. ASCII `[a-z0-9-]`, 1 to 64 chars; no leading/trailing hyphen; no `--`. Must equal the containing directory name (byte-exact, homoglyph-spoof defense). |
| `description` | Required. Non-empty after trim; ≤ 1024 Unicode scalar values. |
| `license` | Optional. SPDX identifier or reference to a bundled license file. |
| `compatibility` | Optional. ≤ 500 Unicode scalar values. |
| `allowed-tools` | Optional. Use text with tool names separated by spaces. Installation refuses a YAML list or mapping. A key without a value does not narrow the tools granted by capabilities. |
| `metadata` | Optional string→string map. May carry `stellar-agent-capabilities`. |

The capability manifest is the space-separated value of
`metadata.stellar-agent-capabilities`. Recognized capability tokens:

| Token | Meaning |
|---|---|
| `read-balance` | Read native XLM + trustline balances. |
| `propose-transaction` | Build an unsigned transaction envelope for review; not sign or submit. |
| `suggest-destination` | Suggest a destination via read-only discovery/preview tools. |
| `observe-event` | Observe a ledger event. The capability maps to no tool and grants nothing. |
| `sign-payment` | Sign and submit a classic payment. Signing-adjacent and gated; inert until the first-invoke gate converts it to a runtime grant. |
| `read-rules` | Read the agent's own context rules (spending-limit budgets, expiry, signer/policy counts). Separately grantable from `read-balance`: rule visibility and balance visibility are distinct concerns. |
| `sign-rule-create` | Install an agent-proposed context rule on-chain. Signing-adjacent and gated; inert until the first-invoke gate converts it to a runtime grant. The per-proposal operator attestation (`RuleProposalSimulated`) fires unconditionally regardless of the grant. |

The bare token `sign-transaction` is always refused with a format error. There is
no flat "sign" capability. Signing is never grantable as a plain manifest token.

### Parse safety

`TOOLSET.md` is parsed as fully untrusted input, independent of any signature check:

- `TOOLSET.md` must be a regular file; a link, a named pipe, or a device is refused
  without waiting.
- 256 KiB file-size cap before parse; non-UTF-8 is rejected, never a panic.
- YAML anchors and aliases are refused at the event level before any tree is built
  (billion-laughs / alias-bomb defense).
- Nesting depth is bounded at 8 for both block and flow styles via an iterative
  event pull loop; deeply nested compact block or flow documents are refused with
  bounded stack use.
- Duplicate mapping keys are refused (viewer-vs-parser confusion defense).
- A `metadata` field that is a text or a list rather than a mapping is refused. A key
  without a value, `~`, or `null` counts as absent.
- A value inside `metadata` that is a list or mapping rather than a string is refused.
- Any other `metadata` key beginning with the reserved prefix `stellar-agent-`
  (other than `stellar-agent-capabilities`) is refused.

## Capability isolation model

The boundary between toolset-declared capabilities and the wallet's signing
infrastructure is structural, not advisory, on the dispatcher's routes.

### What a toolset bounds

- A toolset narrows what `stellar_toolset_invoke` routes. It does not narrow the
  native tools the same MCP server registers: an agent connected to the server can
  call `stellar_pay`, `stellar_balances`, or any other registered tool directly.
- The `toolset` argument of an invocation is chosen by the caller. The server binds
  no session to a toolset.
- The operator policy and the approvals bound native and routed calls alike. They
  are the restriction on what an agent connected to the server may do.
- The pin record a toolset's capabilities are read from is authenticated by an
  HMAC under an installation key in the platform keyring, and carries the
  `TOOLSET.md` digest that both resolver tiers check.

There are two tiers.

The **ungated matrix** maps each non-signing capability to a fixed allowlist of
trusted tool names:

| Capability | Tools granted |
|---|---|
| `read-balance` | `stellar_balances` |
| `propose-transaction` | `stellar_pay`, `stellar_claim`, `stellar_rule_create` (build unsigned / simulate only) |
| `suggest-destination` | `stellar_sep47_discover`, `stellar_sep48_preview_invocation`, `stellar_sep7_parse_uri` |
| `observe-event` | (none) |
| `read-rules` | `stellar_rules_list`, `stellar_rules_get` |

The ungated matrix contains no signing, key-derivation, or policy-mutation tool.
A toolset that declares every capability still cannot resolve a signing tool through
the ungated path, because no such tool exists in the matrix to resolve to. The
build-vs-commit split is load-bearing here: `propose-transaction` grants
`stellar_pay`, `stellar_claim`, and `stellar_rule_create` (which build an unsigned
envelope or a simulated rule proposal only), never `stellar_pay_commit`,
`stellar_claim_commit`, or `stellar_rule_create_commit` (which sign and submit).

The **gated tier** is a separate table for the signing-adjacent capabilities:

| Capability | Tool | Admission |
|---|---|---|
| `sign-payment` | `stellar_pay_commit` | First-invoke grant plus composed payment policy |
| `sign-rule-create` | `stellar_rule_create_commit` | First-invoke gate plus unconditional per-proposal `RuleProposalSimulated` attestation only |

`sign-rule-create`'s first-invoke gate reuses the same payment-shaped
`ToolsetFirstInvokeGate` grant mechanism, with the smart-account C-strkey as
the bucket-matching dimension (a different smart account re-triggers
first-invoke consent, exactly as a different payment destination does) and a
fixed sentinel in place of the asset/amount fields, which carry no
independent meaning for rule creation.

A **signing denylist** names tools by literal string under one rule: every
registry tool annotated destructive, every tool that reaches a signer (the SEP-43
and SEP-53 signing tools return a signature without submitting), and the toolset
dispatcher's own tools `stellar_toolset_list` / `stellar_toolset_invoke` (so a
toolset cannot re-invoke the dispatcher to escalate). A registry test fails when a
destructive tool is missing from the denylist. The denylist and the ungated matrix
are disjoint by literal name, so the gated tools are unreachable from the ungated
resolver.

A toolset action passes only the **four-part check**:

1. The action name resolves, through a closed lookup against the matrix, to a
   `&'static str` registry tool name `T`. The resolved name is a compile-time
   constant. A toolset-supplied string can never become the routed tool name.
2. `T` is in the grant set of some capability `C` (implied by step 1).
3. `C` is in the toolset's declared capability set, read from the authenticated pin
   record.
4. `T` is in the toolset's `allowed_tools`. `allowed_tools` can only subtract from a
   capability grant, never add to it; an empty list applies no narrowing.

The toolset check is additive. After it passes, the routed tool's own dispatch gate
(operator policy, chain, registry checks) still runs. The toolset gate never replaces
those checks.

## Signed install and verification

Installation verifies origin and integrity before extraction, then validates the
package, then gates key-touching capabilities behind an auditor attestation.

The install pipeline:

1. Validate the package name (`[a-z0-9-]`, ≤ 64 chars), the version (SemVer,
   ≤ 64 chars), and the shasum (exactly 64 lowercase hex chars).
2. Load the publisher trust set and check that the publisher key is a member.
3. Recompute the SHA-256 of the package bytes and compare to the supplied shasum,
   constant-time.
4. Verify the publisher's ed25519 signature with `verify_strict` over a
   domain-separated, length-prefixed preimage of
   `(domain tag, package, version, recomputed shasum)`. The shasum in the preimage
   is the locally recomputed digest, not a caller-supplied value, which closes the
   hash-substitution attack.
5. Safe-extract the tar into a staging directory: per-entry type checks, lexical
   containment, no-follow writes, printable ASCII entry names, entry-count and size
   bounds. The extractor never calls `tar::Archive::unpack`.
6. Parse and validate the `TOOLSET.md` bytes of the verified package, not the file in
   the staging directory; roll back on failure.
7. Cross-check that the parsed `name` equals the package name.
8. Run the attestation gate (below) for key-touching toolsets.
9. Write the pin record, authenticated under the installation's pin key, into the
   staged package.
10. Move an installed version aside, move the staged package into place, and remove the
    old version.

A refusal in steps 1 to 9 leaves an installed version as it was, also with `--force`.
When the new version cannot move into place, the old one moves back. When that fails
too, the old version is kept and the error names its path.

An install refuses a toolsets directory that is itself a link, before it creates
anything in the target. `toolsets uninstall` accepts such a directory.

The install holds the toolsets directory lock (`.toolsets.lock` in the toolsets
directory) from before it reads the pin key until the record is written, and
uninstall holds the same lock. The pin-key read-or-mint holds a separate lock at
`<canonical_data_root>/.toolset-pin-key.lock`, independent of `--toolsets-dir`.
This installation-wide lock gives concurrent first installs one key.
Every keyring write to the reserved `stellar-agent-toolsets` service refuses
case-insensitively before opening the entry, except the install's own pin-key mint
under its installation lock. Profile commands report
`validation.installation_key_coordinate` with the field and reserved service.
Owner enrollment requires the profile's canonical owner namespace.

Verification proves origin and integrity, not content safety. A trusted but
compromised publisher, or an operator-added key, can still ship hostile bytes;
the extractor and parser are therefore safe on adversarial input on their own
merits, and signature verification is defense-in-depth layered before them.

### The attestation gate

A toolset that declares a key-touching capability (`sign-payment` or `sign-rule-create`) requires
a `ToolsetAttestation` signed by an auditor key in a **separate** auditor trust set
(`auditor-trust.txt`), distinct from the publisher trust set (`trust.txt`). The
gate fires after the `name == package` identity cross-check and before the package
moves into place. It checks the attestation's `package`, `version`, `shasum`, and
`capabilities` against the verified package, confirms the auditor key is trusted,
and `verify_strict`-checks the auditor signature over a domain-separated,
length-prefixed preimage binding the capability tokens in canonical order. The
attestation domain tag differs in length and content from the publisher signature
tag, so neither signature can be replayed as the other.

An absent or empty auditor trust set fails closed for a key-touching toolset. The
only sanctioned bypass is `--override-attestation`, which logs a structured warning
and proceeds; no environment variable or config default skips the gate. Under
override a key-touching capability (`sign-payment` or `sign-rule-create`) is
persisted inert, and its runtime first-invoke grant still applies at signing time.
A `sign-payment` commit still meets the payment policy gates. A `sign-rule-create`
commit still requires its per-proposal attestation.

The install records its result as one of `attested`, `overridden`, or
`not-required`, reflecting what the gate actually did rather than what flags were
set: `--override-attestation` on a non-key-touching toolset reports `not-required`.

### Trust sets and restored records

The publisher and auditor trust sets (`trust.txt`, `auditor-trust.txt`) default to
plain files in the toolsets directory. They are operator-held files, read at install
time only and not authenticated: a process that can write the toolsets directory as
the operator's user can add a publisher or an auditor before the next install. Keep
the toolsets directory writable by the operator only, or point `--trust-set` and
`--auditor-trust-set` at files kept elsewhere.

The pin record's tag authenticates its install identity and fields. Restoring a
saved toolset directory with its authentic v3 record verifies again, and a saved
grant for that identity can match within its lifetime. Its `installed_at` sets
the first-invoke cutoff. The restored state is one the
operator installed, with its publisher signature and attestation, and restoring it
needs a write to the toolsets directory.

### The pin record and the capability-source invariant

Every install, a forced reinstall included, mints a random 16-byte `install_id`,
encoded as 32 lowercase hex characters and covered by the pin tag.

A successful install writes a pin record holding `package`, `version`, `shasum`,
`publisher`, `installed_at`, `install_id`, the verified `capabilities`, `allowed_tools`, and the
SHA-256 digest of the installed `TOOLSET.md` (`toolset_md_shasum`, mandatory).

The record is JSON of the form `{"v":3, <fields>, "tag":"<64 hex>"}`. The tag is an
HMAC-SHA256 under the installation's pin key, a 32-byte secret in the platform
keyring (service `stellar-agent-toolsets`, account `pin-key`) that the first install
mints. It covers a domain tag and every field, each length-prefixed. A record is
trusted only when its tag verifies, so a record that is edited after the install,
written under another key, or carries no tag grants nothing: the runtime refuses it
with `toolset.pin_unverifiable`. A record whose verified `package` differs from the
directory it is stored under is refused as malformed. So is a record that is no
regular file or larger than 2 MiB.

A record in another format carries no tag and is refused the same way. To use
such a toolset again, uninstall it and install it from
its signed package, or install it with `--force --allow-downgrade`; the install verifies the publisher signature and the attestation
again and writes an authenticated record.

The capability-source invariant: the install gate and the attestation preimage read
capabilities from the parse of the signature-verified package. Every runtime
capability decision reads them from the authenticated pin record, never from a
re-parse of the on-disk `TOOLSET.md`. A toolset installed with no declared capability
whose on-disk `TOOLSET.md` is later edited to add `sign-payment` is still refused at
the signing path, because the runtime reads the pin, not the file. As additional
tamper-evidence, both the ungated and the gated resolver re-read the on-disk
`TOOLSET.md` and recompute its digest. A digest that differs from the pinned one, or
a file that is unreadable, no regular file, or larger than 256 KiB, refuses dispatch. CLI `toolsets run` answers
`toolset.content_digest_mismatch`. MCP `stellar_toolset_invoke` answers a JSON-RPC
internal error whose message starts
`toolset.enforcement_error: toolset.content_digest_mismatch:`.

Uninstall reads no record: a toolset is installed when its pin file exists. It
removes the directory named by the validated requested package name (never a name or
path read from the record), refuses a symlinked leaf, and removes the directory and
pin. A record that does not verify can therefore be removed.

## First-invoke grants and payment policy

Through the dispatcher, `stellar_pay_commit` is reachable only through the gated
resolver, never the ungated path. The gated resolver enforces, in order:

1. A call without `args.envelope_xdr` refuses first with
   `toolset.gated_missing_envelope`. The caller's `asset` and its `amount` or
   `amount_in_stroops` are then validated; an invalid or missing value refuses
   before any approval is queued.
2. The handler decodes `envelope_xdr` and requires one payment to a G, M or C
   destination. A payment to a C address with a memo refuses with
   `validation.contract_payment_memo_unsupported`, another contract call with
   `validation.contract_payment_invalid`, and any other envelope with
   `simulation.divergence`. The handler then loads the profile's
   attestation key and the installation's pin key.
3. The pin record verifies under the installation's pin key, and the on-disk
   `TOOLSET.md` matches the digest it records.
4. The four-part check against the gated matrix: the toolset declares `sign-payment`,
   the action maps to the gated `stellar_pay_commit` constant, and the tool is
   within `allowed_tools`.
5. The first-invoke gate: it looks for a current matching grant in the per-profile
   grant store. Matching is computed from the authoritative destination, asset, and
   amount decoded from the transaction envelope, never from toolset-supplied
   arguments. A non-positive authoritative amount is refused before any grant
   lookup.

If no current matching grant exists (first call, expired grant, or a novel
destination / asset / amount bucket), the gate refuses. On a profile with mainnet
protections it queues nothing and answers the business code
`toolset.first_invoke_unavailable`, because nobody can approve a grant there. On
standard testnet it queues a one-time
`ToolsetFirstInvokeGate` pending approval and returns an approval nonce.
Every approval surface shows the request's complete destination, because the
grant covers that exact account, and a G grant covers every M address on it.
An M destination also shows its base account.
The operator approves out of band with `stellar-agent approve --id <nonce> --profile <name>` (see
[cli-reference/profile-and-governance.md](cli-reference/profile-and-governance.md)),
which records a time-boxed grant. The agent then re-invokes.

A matching grant requires a version 3 HMAC that verifies under the profile's
attestation key and profile/chain binding. It names the current install identity,
package version and package shasum. It must be unexpired, with a lifetime
of at most 30 days, and issued no later than the current time and at or after
the second following the current installation. An invalid install time honors
no grant. Consent issued in the install second re-prompts once. A forged or
edited grant suppresses nothing. A request queued before any reinstall, in the
same second included, yields no grant the new installation honors. Approval
surfaces show the version, the first 12 shasum characters and the install identity.
A pending request without these fields cannot be approved; invoke again to request
fresh consent.

A matching grant suppresses the first-invoke re-prompt. The payment and outer
toolset policies still apply; on standard testnet the outer rule is checked early, then
strictly with the routed account read at preparation and envelope commit, so an
outer floor or reserve applies. A composed `Allow` submits without another approval;
`RequireApproval` from either policy requires consent bound to the executed envelope,
or on a protected profile to the stored intent retained by either payment preparation route.
The earlier policy or grant end limits signing authority. Preparation needs
`propose-transaction` and no signing grant; commit resolves its own grant.
The payment is reserved and debited once per complete accounting key, including
limits from both policies. Complete M destinations retain their mux ID in consent,
submitted transactions, results and receipts. Payment audit rows hash the complete
destination and contain its redaction rather than its raw value.

On protected profiles, both direct and toolset payment preparations store canonical intent.
Either route resumes the same record and retains its approval interval.
A toolset commit probes the endpoint before resolving its business ID.
A matching live preparation already consumed returns `nonce.replayed` when its canonical operation resumes, before envelope binding and queueing.
Otherwise its original envelope must belong to that record.
The original envelope, nonce and expiry remain required invocation proof,
with the original 120-second nonce lifetime and replay checks.
The commit rebuilds from stored intent with the current sequence and prepared
fee, subject to the approved fee bound and current caps.
Its fresh deadline ends strictly before authority, retained execution and grant
expiry, within 120 seconds of rebuilding and with more than 30 seconds to send.
The grant lease spans nonce consumption, final resolution and submission.
Submission holds it through the send, any oracle reads and the complete outcome report.
Final resolution independently checks intent, exact grant facts and grant expiry.
The commit reuses the catch-up source account and obtains one witness over the
final rebuilt bytes. A witness, endpoint, signer or final cap, margin or grant
refusal before nonce consumption leaves the original nonce usable. A later resolver or
revalidation failure after consumption leaves it spent even if nothing is signed.

Legacy envelope-only records retain their original bound and byte equality.
A sendable legacy record can still commit; it receives no intent conversion.
An unsendable record signs nothing. Inspect its status and recovery before
preparing again, to avoid duplicating an exposed payment.

A toolset commit
whose composed decision has another lifetime than the one the record's
approval took refuses that approval with `policy.approval_required`; a direct
commit of the record completes it. A policy-required commit queues before
consuming its protocol nonce; an unknown nonce queues nothing on a protected profile. There
the queued consent binds the operation that the running server
prepared for the nonce. A supplied operation target must name that same operation;
identical envelope bytes do not make different business IDs interchangeable.
An unreadable nonce-lookup clock returns `wallet.clock_error` without queueing or consuming the nonce.
An unreadable approval-insertion clock returns the same code before any approval write.
After a server restart, a commit without approval
proof for an earlier preparation refuses `nonce.expired` and queues nothing,
so the agent prepares again. After queueing, a restart can complete from the
durable entry with complete approval proof and the still-live invocation proof.
Delayed queueing preserves the canonical record's full signed lifetime.
The pending approval cap counts 4,096 distinct nonces across all retained
payloads and recovery bindings. Pending, attested, rejected, consumed and expired
payloads count. A payload and its binding count once. A binding without a
payload still counts until its retention ends. A new consent at the cap refuses
with an internal error. Its message starts with `approval.store_error` for a
direct `stellar_pay` or a toolset payment on a protected profile. It starts with
`toolset.gated_approval_create` for a toolset payment on standard testnet. A
first-invoke gate at the cap refuses with an internal error whose message starts
`toolset.enforcement_error: toolset.io_error: approval_store_insert:`.
Run `stellar-agent approve gc --profile <profile>` to collect expired payloads;
add `--include-consumed` to also collect consumed payloads before expiry.
Consumed tombstones require independent durable consumption evidence.
For `approve gc`, that is a receipt marked submitted and approval-consumed, a
protected nonce marker, authenticated durable Consumed state, or an MPP authorization that
is Authorized, ReceiptObserved or in a terminal state (Settled, Failed, Refused,
ExpiredUnresolved, AuthorizedWithheld or Indeterminate).
Preparing an MPP charge under an approval collects expired rows on the same MPP evidence.
On standard testnet, it is also the protected time floor at or past the expiry of a
consumed x402 payment, rule, payment or trustline approval.
This shortcut requires authenticated absence of retained protected origin and no protected entry evidence.
Insertion pruning accepts receipt evidence and matching session grants.
A library caller supplies a session grant only for an already consumed row.
The grant binds every retained field and lasts until removal, collection,
replacement, or closing the store. Reinserting the nonce requires fresh evidence.
Bound recovery insertion uses the same eligibility for capacity and pruning.
Expired pending, attested and rejected payloads are collected without evidence.
Receipt evidence comes from the approval store's own state root, under
`receipts/<profile>.json`. Collection reads it without creating files or directories.
Missing, unreadable or invalid receipts supply no evidence. Consumed payloads remain until eligible
collection, and retained bindings can keep their slots occupied after collection.
Rejected, consumed and retained-expired consent cannot authorize another send.
Rejecting a consumed inbox row leaves it unchanged, at every age.
Repeated consumption preserves the first digest, outcome, signed fields and clocks.
An exact digest and outcome replay writes nothing. A different digest or outcome,
or consumption of a rejected row, refuses without changing the row.
Replay and revocation protection survive payload collection, deletion and
restoration of an older pending file. Retry with the same
business ID to recover the stored result; an uncertain submission needs status
reconciliation by its transaction hash, not a replacement payment.
A crash between the protected window preparation and the spend of the
authorization leaves the operation authorized and unsent. Retries and repeats
then refuse `network.protected_authorization_refused` and send nothing until the
authorization expires.

A C destination is paid through the asset's contract. An envelope with any
other contract call is refused with `validation.contract_payment_invalid`, a
memo with `validation.contract_payment_memo_unsupported`, and a W address with
`validation.contract_payment_unavailable`.
These refusals come before the outer gate, the first-invoke grant, and any
approval, nonce, or request. On mainnet the admission, freshness, and chain
refusals of the payment action come first. A grant for a C recipient names the
complete C address. A grant for a G or M recipient never covers it.

### Grant and installation locks

Grant writers and installers coordinate through two advisory lock files:

- `<toolsets_root>/.toolsets.lock`: install, forced reinstall, and uninstall
  hold it exclusively. The gated resolver holds it shared.
- `<grant store>.lock`, beside the per-profile grant store: every grant
  insertion and revocation holds it exclusively from before it loads the store
  until its last write. This includes `approve`, the approval UI, and
  `audit acknowledge-outbox-loss`. Rule-creation grant lookups hold it shared.
  Other gated actions hold it exclusively while looking for a grant.

The resolver takes the toolsets lock before the grant lock and never waits for
either. It releases both before it queues a first-invoke approval. A held lock
refuses `audit acknowledge-outbox-loss` with `approval.writer_locked` before it
revokes anything. The resolver and the grant writer `record_first_invoke_grant`
return `toolset.coordination_busy` as a library result, which each surface
wraps:

- MCP payment and rule-creation invocation answer the business code `toolset.coordination_busy`.
  Retry the same invocation after the writer returns.
- `approve` answers `approval.grant_persist`, whose detail is the nested
  `toolset.coordination_busy` diagnostic. Its consent audit row is already
  written, and the pending approval stays queued.
- The approval UI answers HTTP 503 with status `unavailable` and
  `retriable: false` when the grant write fails, a busy grant lock included.

Retry once the other operation ends. Rule-creation lookup treats an absent
grant lock file as no grant. Other actions create an absent grant lock file.
Stored grants and their expiry stay unchanged.

A resolved grant can be rechecked for the same invocation under shared locks.
The recheck finds that exact grant and installation again; another grant with
equal coverage does not substitute for it. It reads the clock after taking both
locks, refuses at or after the stored expiry, and never renews it. It creates,
repairs, and prunes nothing. While it holds its locks, no install, uninstall, or
grant change proceeds.

Resolution and recheck run under the profile's effective protection
requirements, which its chain and its `protections` setting derive. The grant's
attestation binding must name the call's profile and the exact CAIP-2 chain of
those requirements. Otherwise both refuse with `toolset.binding_mismatch` before
any lock, store, or clock is read. Through `stellar_toolset_invoke`, the
resolution's refusal arrives inside a `toolset.enforcement_error:` internal
error, and the recheck's as a business code. A recheck under other requirements than the
resolution's refuses with `toolset.grant_invocation_mismatch`. The grant lookup
compares the profile, chain, installation, and invocation, never the
`protections` setting. When only that setting changes on the same chain, a new
resolution finds the same stored grant with its original expiry. This holds
while the grant is unexpired, unrevoked, unreplaced, and from the unchanged
installation. The lookup takes the first stored grant that verifies, not the
previous grant's identity, so a replacement grant is selected instead.
The requirements narrow which checked grant a payment may use; they
enable no write. On protected testnet, `stellar_toolset_invoke` applies
mainnet checks to `stellar_pay` and `stellar_pay_commit`. Other write actions
return `profile.protected_writes_unavailable`. A read action needs the
`v1` engine there. The `noop` engine refuses it with `policy.engine_required`.

A `stellar_pay_commit` action of `stellar_toolset_invoke` runs the recheck
before it uses the nonce and holds the grant lease through submission. The
lease ends when submission returns, after the send, any oracle reads and the
outcome report; a cancelled commit drops it at once. Owed approval consumption
completes after the lease ends. The lease grants no write authority and does
not stop the clock. No CLI command runs it. It answers these refusals as
business codes:

- `toolset.grant_invocation_mismatch`: the invocation or the protection
  requirements differ from the ones the grant was verified for.
- `toolset.coordination_busy`: an install, uninstall, or grant writer holds a
  lock.
- `toolset.coordination_unavailable`: a lock file is absent.
- `toolset.grant_changed`: the installation changed, or the grant was revoked,
  replaced, or no longer verifies.
- `toolset.grant_expired`: the clock reads at or after the stored expiry.
- `wallet.clock_error`: either lease clock read fails. No lease is returned,
  nonce consumed, transaction signed, or transaction sent.

Binding, pin record, manifest, capability, amount, and grant store failures
return the resolver's own results. The locks bind only wallet processes; they do not stop
edits by other programs, which the record and grant authentication still catch.

## CLI commands

The subcommand group is `stellar-agent toolsets` (plural). All four subcommands are
local and offline (no network calls, no chain signing) and print a JSON envelope.
`install`, `list`, and `run` read the installation's pin key from the platform
keyring; `install` mints it on the first install.
Each prints its success and error envelopes on stdout.
Exit code is `0` on success, `1` on any error. The toolsets root defaults to the
OS-conventional toolsets directory; `--toolsets-dir <PATH>` overrides it on every
subcommand.

### `toolsets install <PKG@VERSION>`

Installs a toolset from a local signed `.tar.gz` and runs the verification and
attestation pipeline above.

Positional: `<PKG@VERSION>`: `<name>@<version>`, e.g. `balance-reporter@1.0.0`.

| Flag | Meaning | Req/Opt | Default |
|---|---|---|---|
| `--file <PATH>` | Path to the `.tar.gz` package. | Required | none |
| `--shasum <HEX>` | Expected SHA-256 of the package (64 lowercase hex chars). | Required | none |
| `--signature <HEX>` | Publisher ed25519 signature (128 hex chars / 64 bytes). | Required | none |
| `--publisher <G-STRKEY>` | Publisher ed25519 public key as a Stellar G-strkey. | Required | none |
| `--trust-set <PATH>` | Publisher trust-set file. | Optional | `<toolsets_dir>/trust.txt` |
| `--toolsets-dir <PATH>` | Toolsets root override. | Optional | OS-conventional toolsets dir |
| `--force` | Reinstall even if already installed. Also replaces a directory of the toolset's name that has no pin record. | Optional | `false` |
| `--allow-downgrade` | Allow installing an older version, or replacing a pin record that is malformed or does not verify (only effective with `--force`). | Optional | `false` |
| `--attestation-file <PATH>` | JSON `ToolsetAttestation` file; required for key-touching toolsets unless overridden. | Optional | none |
| `--auditor-trust-set <PATH>` | Auditor trust-set file (distinct from the publisher trust set). | Optional | `<toolsets_dir>/auditor-trust.txt` |
| `--override-attestation` | Bypass the attestation gate for key-touching toolsets; the only sanctioned bypass. | Optional | `false` |

```bash
stellar-agent toolsets install balance-reporter@1.0.0 \
  --file ./balance-reporter-1.0.0.tar.gz \
  --shasum 3b1f...e9 \
  --signature a4c5...7b \
  --publisher GABC...WXYZ
```

On success, `data` carries `package`, `version`, and `attestation` (`attested` /
`overridden` / `not-required`). On failure, `error.code` is
`toolsets.install_failed` for every refusal reason (parse, attestation-gate, or
install-library failure); the distinguishing detail is in `error.message`. A
keyring failure while reading or minting the pin key carries its keyring code.

Versions compare by SemVer precedence, so a version that differs only in its build
metadata (`1.0.0+a` over `1.0.0+b`) is no downgrade.

Without `--force`, an existing record that is malformed or does not verify counts as
installed. `--force` over such a record refuses unless `--allow-downgrade` is also set,
because the recorded version cannot be trusted for the downgrade check; the
message names the cause and both ways out. Uninstalling first is the plain path.

A directory of the toolset's name without a pin record is not an installed toolset. The
install refuses it and names its path; `--force` replaces it. A file or a link of that
name is refused also with `--force`: move it away first.

The package, the attestation file, and the trust sets must be regular files or links to
one. A named pipe is refused without waiting.

### `toolsets list`

Enumerates installed toolsets and their declared actions as JSON. This is the
canonical scriptable enumeration. It is read from pin records, not parsed from
help text. A pin record that does not verify under the installation's pin key is
skipped with a warning; before the first install, when no pin key exists, the list
is empty. Each entry reports `name`, `description` (always empty; the pin record stores no
description), `capabilities`, `allowed_tools`, `version`, and `actions` (the tool names reachable
through the ungated matrix; gated tools such as `stellar_pay_commit` are not listed
here because they are reachable only through the gated path). A toolsets directory that
does not exist lists no toolset. One that cannot be examined is a failed listing, which
answers `toolsets.list_failed`.

| Flag | Meaning | Req/Opt | Default |
|---|---|---|---|
| `--toolsets-dir <PATH>` | Toolsets root override. | Optional | OS-conventional toolsets dir |

```bash
stellar-agent toolsets list
```

### `toolsets run <TOOLSET-NAME> <ACTION>`

Runs the four-part capability enforcement check for a toolset action and resolves the
trusted registry tool it routes to. It does **not** execute the routed tool; on
success `data` carries the `routed_to` tool name and a note that execution is
not wired in the CLI. Use the MCP surface for execution.

Positionals: `<TOOLSET-NAME>`: the installed package name (e.g. `balance-reporter`);
`<ACTION>`: the exact registry tool name granted by the toolset's capabilities
(e.g. `stellar_balances`). The command checks only the ungated matrix, so a gated
action such as `stellar_pay_commit` answers `toolset.unknown_action`.

| Flag | Meaning | Req/Opt | Default |
|---|---|---|---|
| `--toolsets-dir <PATH>` | Toolsets root override. | Optional | OS-conventional toolsets dir |

```bash
stellar-agent toolsets run balance-reporter stellar_balances
```

On enforcement failure `error.code` is one of `toolset.not_installed`,
`toolset.pin_unverifiable`, `toolset.content_digest_mismatch`,
`toolset.unknown_action`, `toolset.capability_not_declared`, or
`toolset.tool_not_allowed`. The MCP `stellar_toolset_invoke` tool uses the same
codes for the same failures, except that it reports a digest mismatch inside a
`toolset.enforcement_error:` internal error. Other failures return
`toolsets.dir_resolve_failed`, `toolset.io_error`, or `toolset.error`.

### `toolsets uninstall <PACKAGE>`

Removes an installed toolset's directory and pin record. Refuses if the toolset is not
installed. A refused uninstall, a held toolsets lock included, answers
`toolsets.uninstall_failed`. It reads no pin record, so it also removes a toolset whose record
does not verify (`toolset.pin_unverifiable`); that is the first step of reinstalling
such a toolset. Grants approved for the removed package do not apply to a later install,
including a forced reinstall or an install after manual removal. Each install
needs fresh consent for its new identity.

Positional: `<PACKAGE>`: the package name (`[a-z0-9-]`).

| Flag | Meaning | Req/Opt | Default |
|---|---|---|---|
| `--toolsets-dir <PATH>` | Toolsets root override. | Optional | OS-conventional toolsets dir |

```bash
stellar-agent toolsets uninstall balance-reporter
```

## MCP tools

MPP tools are intentionally absent from the toolset registry. An installed
toolset cannot prepare, commit, inspect, record, or reconcile an MPP
authorization; use the full MCP server or the operator CLI directly.

The MCP server exposes two statically registered toolset tools. Their routing is
dynamic (it reads installed pin records at call time), but the tools themselves are
fixed. The server reads the pin key from the platform keyring at every call. See
[mcp.md](mcp.md) for the server as a whole.

### `stellar_toolset_list`

Takes no arguments and returns a JSON array of installed-toolset entries. Each entry
has the same per-toolset shape as the elements of the `toolsets` array inside the
`toolsets list` command's `data.toolsets`; the MCP tool returns the bare array
rather than the standard `{ ok, data, request_id }` envelope. It reads the
toolsets root and the pin key that `stellar_toolset_invoke` reads: the
OS-conventional toolsets directory and the installation's pin key, which it
never mints. Read-only and non-destructive.

```json
{}
```

### `stellar_toolset_invoke`

Invokes a named action of an installed toolset, routing it through the four-part
enforcement check to the trusted tool it maps to, then running that tool's own
dispatch gate.

The dispatcher is annotated destructive (`destructiveHint = true`,
`readOnlyHint = false`), because its signing actions route to the signing commit
tools. With enabled mainnet setup, only exact `stellar_pay` and
`stellar_pay_commit` actions enter payment routing. The signed outer rule meets
ordinary payment minimums. Other mainnet actions and incomplete setup refuse.
On testnet its own gate evaluates payment effects provisionally before the
routed gate runs, and the routed preparation or envelope commit then evaluates
the same outer rule strictly.

| Field | Meaning |
|---|---|
| `toolset` | Installed package name, e.g. `balance-reporter`. |
| `action` | Exact registry tool name the toolset's capabilities grant, e.g. `stellar_balances`, `stellar_pay`. |
| `chain_id` | Optional CAIP-2 chain id forwarded to the routed tool; ignored by tools that do not require it. |
| `args` | JSON object of tool-specific arguments forwarded to the routed tool. |

```json
{
  "toolset": "balance-reporter",
  "action": "stellar_balances",
  "chain_id": "stellar:testnet",
  "args": { "account_id": "GABC...WXYZ" }
}
```

The dispatcher compares `toolset` and `action` exactly as sent. A name with an
escape sequence, a control character, other whitespace or case, or an extra prefix
or suffix names no installed toolset or matrix tool: it answers
`toolset.not_installed` or `toolset.unknown_action` and queues nothing. While the
profile is halted, such a name refuses with `profile.halted`, because a name
without a descriptor takes the halt check. The dispatcher's own policy
gate evaluates the same original strings, and so does the strict outer
evaluation of a routed payment. Error and log text sanitizes them.

No signing, key, or policy tool is reachable through an ungated capability, so an
`action` naming a signing tool returns `toolset.unknown_action` (the tool is not in
the matrix to resolve). The two gated tools are the exception. For a
`sign-rule-create` toolset, `args` must carry the `approval_nonce` of a pending rule
proposal, or the call refuses with `toolset.gated_missing_approval_nonce`. For a `sign-payment` toolset, `action: "stellar_pay_commit"` is routed
through the gated resolver instead: `args` must carry the `envelope_xdr` produced by
a prior `stellar_pay` simulate call, and its `asset` with `amount` or
`amount_in_stroops`. The destination, asset, and amount are decoded authoritatively
from that envelope. If the first-invoke gate fires, the call returns
`toolset.first_invoke_approval_required` with the approval nonce on standard testnet,
and `toolset.first_invoke_unavailable` on a protected profile; once a grant exists,
the composed payment policies decide whether per-action approval is required. When
they require it, a gated commit without `approval_nonce` queues that approval and answers
`policy.approval_required`. `error.details.approval` carries the block that
`stellar_pay` returns, with the nonce. After the operator approves, repeat the
commit with `approval_nonce`.
