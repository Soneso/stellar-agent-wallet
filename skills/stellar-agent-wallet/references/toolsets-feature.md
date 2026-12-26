# The wallet's toolsets feature

This file describes a built-in wallet feature called **toolsets** (a
capability-isolation mechanism). Do not confuse it with the knowledge skill you
are reading right now.

| | Knowledge skill (this package) | Wallet toolset (the feature) |
|---|---|---|
| Purpose | Teaches you how to use the wallet | Narrows what the toolset dispatcher routes |
| Form | Documentation you read | A signed, installed package the wallet enforces |
| Effect | Gives you context | Grants a narrow, wallet-enforced capability set |
| Execution | You read and act on it | The wallet never executes its body; it is data |

A wallet toolset declares a narrow capability set that the toolset dispatcher
(`stellar_toolset_invoke`) routes. The wallet treats the toolset as data: a
manifest plus a capability declaration. It never executes toolset-supplied code.
Its ungated capabilities never route a toolset to a signing, key, or policy
tool. The only signing tools a toolset reaches are `stellar_pay_commit`
and `stellar_rule_create_commit`, through the gated `sign-payment` and
`sign-rule-create` capabilities, each behind a first-invoke grant. Payment
consent follows the composed policies; rule creation requires approval.

What a toolset does not do: it does not narrow the native tools the same MCP
server registers, which an agent connected to the server can call directly. The
`toolset` argument of an invocation is chosen by the caller, and the server binds
no session to a toolset. The operator policy and the approvals bound native and
routed calls alike. The pin record a toolset's capabilities come from is
authenticated by an HMAC under an installation key in the platform keyring and
carries the `TOOLSET.md` digest that both resolver tiers check. This feature
narrows the dispatcher's routes. It does not teach an agent.

For the broader MCP tool surface used to invoke actions, see `./mcp-tools.md`
(ships alongside this file).

## What a wallet toolset is

A toolset is a directory named `<package>` containing a `TOOLSET.md` file in the
agentskills format: YAML frontmatter followed by a Markdown instruction body.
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
| `name` | Required. ASCII `[a-z0-9-]`, 1-64 chars; no leading/trailing hyphen; no `--`. Must equal the containing directory name (byte-exact, homoglyph-spoof defense). |
| `description` | Required. Non-empty after trim; <= 1024 Unicode scalar values. |
| `license` | Optional. SPDX identifier or reference to a bundled license file. |
| `compatibility` | Optional. <= 500 Unicode scalar values. |
| `allowed-tools` | Optional. Use text with tool names separated by spaces. Installation refuses a YAML list or mapping. A key without a value does not narrow the tools granted by capabilities. |
| `metadata` | Optional string->string map. May carry `stellar-agent-capabilities`. |

The capability manifest is the space-separated value of
`metadata.stellar-agent-capabilities`.

## Capability tokens

| Token | Meaning |
|---|---|
| `read-balance` | Read native XLM + trustline balances. |
| `propose-transaction` | Build an unsigned transaction envelope for review; not sign or submit. |
| `suggest-destination` | Suggest a destination via read-only discovery/preview tools. |
| `observe-event` | Observe a ledger event. No tool is wired to this capability yet, so it grants nothing. |
| `sign-payment` | Sign and submit a classic payment. Signing-adjacent and gated; inert until the first-invoke gate converts it to a runtime grant. |
| `read-rules` | Read the agent's own context rules (spending-limit budgets, expiry, signer/policy counts). Separately grantable from `read-balance`. |
| `sign-rule-create` | Install an agent-proposed context rule on-chain. Signing-adjacent and gated; inert until the first-invoke gate converts it to a runtime grant. The per-proposal operator attestation fires regardless of the grant. |

The bare token `sign-transaction` is always refused with a format error. There
is no flat "sign" capability. Signing is never grantable as a plain manifest
token.

## Capability isolation model

The boundary between toolset-declared capabilities and the wallet's signing
infrastructure is structural, not advisory. There are two tiers.

### Ungated matrix

The ungated matrix maps each non-signing capability to a fixed allowlist of
trusted tool names:

| Capability | Tools granted |
|---|---|
| `read-balance` | `stellar_balances` |
| `propose-transaction` | `stellar_pay`, `stellar_claim`, `stellar_rule_create` (build unsigned / simulate only) |
| `suggest-destination` | `stellar_sep47_discover`, `stellar_sep48_preview_invocation`, `stellar_sep7_parse_uri` |
| `observe-event` | (none) |
| `read-rules` | `stellar_rules_list`, `stellar_rules_get` |

The ungated matrix contains no signing, key-derivation, or policy-mutation tool.
A toolset that declares every capability still cannot resolve a signing tool
through the ungated path, because no such tool exists in the matrix to resolve
to. The build-vs-commit split is load-bearing: `propose-transaction` grants
`stellar_pay`, `stellar_claim`, and `stellar_rule_create` (which build an
unsigned envelope or a simulated rule proposal), never `stellar_pay_commit`,
`stellar_claim_commit`, or `stellar_rule_create_commit` (which sign and submit).

### Gated tier

A separate table for the two signing-adjacent capabilities:

| Capability | Tool | Admission |
|---|---|---|
| `sign-payment` | `stellar_pay_commit` | First-invoke grant plus composed payment policy |
| `sign-rule-create` | `stellar_rule_create_commit` | First-invoke gate plus unconditional per-proposal operator attestation only |

### Signing denylist

A signing denylist names tools by literal string under one rule: every registry
tool annotated destructive, every tool that reaches a signer (the SEP-43 and SEP-53
signing tools return a signature without submitting), and the toolset dispatcher's
own tools `stellar_toolset_list` / `stellar_toolset_invoke` (so a toolset cannot
re-invoke the dispatcher to escalate). The denylist and the ungated matrix are
disjoint by literal name, so the gated tools are unreachable from the ungated
resolver.

### The four-part check

A toolset action passes only this check:

1. The action name resolves, through a closed lookup against the matrix, to a
   `&'static str` registry tool name `T`. The resolved name is a compile-time
   constant; a toolset-supplied string can never become the routed tool name.
2. `T` is in the grant set of some capability `C` (implied by step 1).
3. `C` is in the toolset's declared capability set, read from the authenticated
   pin record.
4. `T` is in the toolset's `allowed_tools`. `allowed_tools` can only subtract from
   a capability grant, never add to it; an empty list applies no narrowing.

The toolset check is additive. After it passes, the routed tool's own dispatch
gate (operator policy, chain, registry checks) still runs. The toolset gate never
replaces those checks.

## Parse safety

`TOOLSET.md` is parsed as fully untrusted input, independent of any signature
check:

- `TOOLSET.md` must be a regular file; a link, a named pipe, or a device is refused
  without waiting.
- 256 KiB file-size cap before parse; non-UTF-8 is rejected, never a panic.
- YAML anchors and aliases are refused at the event level before any tree is
  built (billion-laughs / alias-bomb defense).
- Nesting depth is bounded at 8 for both block and flow styles via an iterative
  event pull loop.
- Duplicate mapping keys are refused (viewer-vs-parser confusion defense).
- A `metadata` field that is a text or a list rather than a mapping is refused. A key
  without a value, `~`, or `null` counts as absent.
- A value inside `metadata` that is a list or mapping rather than a string is refused.
- Any other `metadata` key beginning with the reserved prefix `stellar-agent-`
  (other than `stellar-agent-capabilities`) is refused.

## Signed install and auditor attestation

Installation verifies origin and integrity before extraction, then validates the
package, then gates key-touching capabilities behind an auditor attestation.

Install pipeline:

1. Validate the package name (`[a-z0-9-]`, <= 64 chars), the version (SemVer,
   <= 64 chars), and the shasum (exactly 64 lowercase hex chars).
2. Load the publisher trust set and check that the publisher key is a member.
3. Recompute the SHA-256 of the package bytes and compare to the supplied
   shasum, constant-time.
4. Verify the publisher's ed25519 signature with `verify_strict` over a
   domain-separated, length-prefixed preimage of
   `(domain tag, package, version, recomputed shasum)`. The shasum in the
   preimage is the locally recomputed digest, not a caller-supplied value, which
   closes the hash-substitution attack.
5. Safe-extract the tar into a staging directory: per-entry type checks, lexical
   containment, no-follow writes, printable ASCII entry names, entry-count and size
   bounds. The extractor never calls `tar::Archive::unpack`.
6. Parse and validate the `TOOLSET.md` bytes of the verified package, not the file
   in the staging directory; roll back on failure.
7. Cross-check that the parsed `name` equals the package name.
8. Run the attestation gate for key-touching toolsets.
9. Write the pin record, authenticated under the installation's pin key, into the
   staged package.
10. Move an installed version aside, move the staged package into place, and
    remove the old version.

A refusal in steps 1 to 9 leaves an installed version as it was, also with
`--force`. When the new version cannot move into place, the old one moves back.
When that fails too, the old version is kept and the error names its path.

Install, forced reinstall, and uninstall hold the toolsets directory lock
(`.toolsets.lock`) exclusively. The gated resolver holds the same lock shared.
It refuses without waiting while the exclusive lock is held.
The first install mints the pin key in the platform keyring.

Verification proves origin and integrity, not content safety. The extractor and
parser are safe on adversarial input on their own merits; signature verification
is defense-in-depth layered before them.

The publisher and auditor trust sets (`trust.txt`, `auditor-trust.txt`) default to
plain operator-held files in the toolsets directory, read at install time only and
not authenticated. A restored toolset directory with its authentic v3 record
verifies again, and a saved grant for that install identity can match within its
lifetime. The restored state is one the operator installed.

### The attestation gate

`sign-payment` and `sign-rule-create` are key-touching capabilities.
A toolset that declares either one requires a `ToolsetAttestation` signed by an auditor key in a **separate** auditor
trust set (`auditor-trust.txt`), distinct from the publisher trust set
(`trust.txt`). The gate fires after the `name == package` identity cross-check
and before the package moves into place. It checks the attestation's `package`, `version`,
`shasum`, and `capabilities` against the verified package, confirms the auditor
key is trusted, and `verify_strict`-checks the auditor signature over a
domain-separated, length-prefixed preimage binding the capability tokens in
canonical order. The attestation domain tag differs in length and content from
the publisher signature tag, so neither signature can be replayed as the other.

An absent or empty auditor trust set fails closed for a key-touching toolset. The
only sanctioned bypass is `--override-attestation`, which logs a structured
warning and proceeds; no environment variable or config default skips the gate.
Under override, a key-touching capability (`sign-payment` or `sign-rule-create`)
is persisted inert, and its runtime first-invoke grant still applies at signing
time. A `sign-payment` commit still meets the payment policy gates. A
`sign-rule-create` commit still requires the per-proposal operator attestation.

The install records its result as one of `attested`, `overridden`, or
`not-required`, reflecting what the gate actually did rather than what flags were
set: `--override-attestation` on a non-key-touching toolset reports `not-required`.

### The pin record and the capability-source invariant

Every install, a forced reinstall included, mints a random 16-byte `install_id`,
encoded as 32 lowercase hex characters and covered by the pin tag.

A successful install writes a pin record holding `package`, `version`, `shasum`,
`publisher`, `installed_at`, `install_id`, the verified `capabilities`, `allowed_tools`, and the
mandatory SHA-256 digest of the installed `TOOLSET.md`. The record is
`{"v":3, <fields>, "tag":"<64 hex>"}`, the tag an HMAC-SHA256 over every field under
the installation's pin key. A record that does not verify (edited, written under
another key, or carrying no authentication tag) grants nothing and
refuses with `toolset.pin_unverifiable`; the operator uninstalls the toolset and
installs it again, or installs it with `--force --allow-downgrade`.

The capability-source invariant: the install gate and the attestation preimage
read capabilities from the parse of the signature-verified package. Every
runtime capability decision reads them from the authenticated pin record, never
from a re-parse of the on-disk `TOOLSET.md`. A toolset installed with no declared
capability whose on-disk `TOOLSET.md` is later edited to add `sign-payment` is
still refused at the signing path, because the runtime reads the pin, not the
file. As additional tamper-evidence, both resolver tiers re-read the on-disk
`TOOLSET.md` and recompute its digest. A mismatch or an unreadable file refuses
dispatch. CLI `toolsets run` answers `toolset.content_digest_mismatch`. MCP
`stellar_toolset_invoke` answers a JSON-RPC internal error whose message starts
`toolset.enforcement_error: toolset.content_digest_mismatch:`.

## First-invoke grants and payment policy

Through the dispatcher, `stellar_pay_commit` is reachable only through the gated
resolver, never the ungated path. The gated resolver enforces, in order:

1. A call without `args.envelope_xdr` refuses with `toolset.gated_missing_envelope`.
   The caller's `asset` and its `amount` or `amount_in_stroops` are then
   validated; an invalid or missing value refuses before any approval is queued.
2. The handler decodes `envelope_xdr` and requires one payment to a G, M or C
   destination. A payment to a C address with a memo refuses with
   `validation.contract_payment_memo_unsupported`, another contract call with
   `validation.contract_payment_invalid`, and any other envelope with
   `simulation.divergence`. The handler then loads the profile's
   attestation key and the installation's pin key.
3. The pin record verifies, and the on-disk `TOOLSET.md` matches its digest.
4. The four-part check against the gated matrix: the toolset declares
   `sign-payment`, the action maps to the gated `stellar_pay_commit` constant,
   and the tool is within `allowed_tools`.
5. The first-invoke gate: it looks for a current matching grant in the
   per-profile grant store. Matching is computed from the authoritative
   destination, asset, and amount decoded from the transaction envelope, never
   from toolset-supplied arguments. A non-positive authoritative amount is refused
   before any grant lookup.

If no current matching grant exists (first call, expired grant, or a novel
destination / asset / amount bucket), the gate refuses. On a profile with mainnet
protections it queues nothing and answers the business code
`toolset.first_invoke_unavailable`, because nobody can approve a grant there. On
standard testnet it queues a one-time `ToolsetFirstInvokeGate` pending approval
and returns an approval nonce. The operator approves out of band with
`stellar-agent approve --id <nonce> --profile <name>`, which records a time-boxed grant. The
agent then re-invokes. A `sign-payment` grant for a G account covers that account
and its M addresses. A grant for an M address covers only that address.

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

A matching grant suppresses the first-invoke re-prompt. The routed payment and
outer invocation policies compose; on standard testnet the outer rule is checked early,
then strictly with the routed account read, so an outer floor or reserve
applies. `Allow` submits unattended, while either
policy's `RequireApproval` requires consent bound to the executed envelope,
or on a protected profile to the stored intent retained by either payment preparation route.
Preparation requires `propose-transaction` without a signing grant. Commit
checks its own grant under the profile's protection requirements, which the
recheck requires unchanged. It retains its lease until submission returns,
after the send, any oracle reads and the outcome report, and releases it before
later recovery. Its signing authority stops at the earliest policy or grant
end; the lease neither renews that end nor stops the clock. Limits from both
policies account for one payment.
On protected profiles, both direct and toolset payment preparations store canonical intent.
Either route resumes the same record and retains its approval interval.
A toolset commit probes the endpoint before resolving its business ID.
A matching live preparation already consumed returns `nonce.replayed` when its canonical operation resumes, before envelope binding and queueing.
Otherwise its original envelope must belong to that record.
Proofless queueing also requires the nonce's prepared operation to equal the supplied operation target.
Identical envelopes under different business IDs do not satisfy this check.
An unreadable nonce-lookup clock returns `wallet.clock_error` without queueing or consuming the nonce.
An unreadable approval-insertion clock returns the same code before any approval write.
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
A composed decision whose lifetime differs from the one the
record's approval took refuses that approval with `policy.approval_required`;
commit the record directly instead.
Keep the same business ID for recovery; reconcile an uncertain send by its hash.

A gated payment or rule-creation call that meets an install, uninstall, or
grant write in progress answers the business code `toolset.coordination_busy`.
Rule-creation grant lookups share a read lock and do not block each other.
Retry the call once that write ends.

## How an agent invokes a toolset action

The agent never executes a toolset body. It enumerates installed toolsets, then
invokes a named action through the dispatcher, which runs the four-part check and
routes to the trusted registry tool.

1. Call `stellar_toolset_list` to discover installed toolsets and their reachable
   actions.
2. Call `stellar_toolset_invoke` with the toolset name, action, optional `chain_id`,
   and tool-specific `args`.

### `stellar_toolset_list`

Takes no arguments. Returns a JSON array of installed-toolset entries. Each entry
reports `name`, `description` (always empty; the pin record stores no
description), `capabilities`, `allowed_tools`, `version`, and `actions` (the tool
names reachable through the ungated matrix; gated tools such as
`stellar_pay_commit` are not listed here because they are reachable only through
the gated path). A toolset whose record does not verify is left out. Read-only and
non-destructive.

```json
{}
```

### `stellar_toolset_invoke`

Annotated destructive (`destructiveHint = true`, `readOnlyHint = false`): its
signing actions route to the signing commit tools. Enabled mainnet setup admits
only exact `stellar_pay` and `stellar_pay_commit` actions. The signed outer rule
must meet payment minimums; incomplete setup and other actions refuse. On
testnet the outer rule is evaluated provisionally before routing and strictly,
with the raw names and authoritative payment facts, in the routed stage.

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

No signing, key, or policy tool is reachable through an ungated capability, so an
`action` naming a signing tool returns `toolset.unknown_action` (the tool is not in
the matrix to resolve). The two gated tools are the exception. For a `sign-payment` toolset, `action:
"stellar_pay_commit"` is routed through the gated resolver instead: `args` must
carry the `envelope_xdr` produced by a prior `stellar_pay` simulate call, and its
`asset` with `amount` or `amount_in_stroops`. The destination, asset, and amount
are decoded authoritatively from that envelope.
If the first-invoke gate fires, the call returns
`toolset.first_invoke_approval_required` with the approval nonce on standard
testnet, and `toolset.first_invoke_unavailable` on a protected profile; once a grant
exists, the composed payment policies determine whether consent is required. A
payment commit without `approval_nonce` that needs it answers
`policy.approval_required` and carries the approval in `error.details.approval`,
as `stellar_pay` returns it. Repeat the commit with that nonce after the
operator approves. For a
`sign-rule-create` toolset, `action: "stellar_rule_create_commit"` takes the same
gated route, and the operator attestation over the proposal is always required.
That route requires `args.approval_nonce` from `stellar_rule_create` and refuses
with `toolset.gated_missing_approval_nonce` without it. A spent proposal answers
`policy.approval_consumed`.

The dispatcher compares `toolset` and `action` exactly as sent. A name with an
escape sequence, a control character, or changed case answers
`toolset.not_installed` or `toolset.unknown_action`.

Wallet tool results use the envelope `{ok, data|error, request_id}`, except that
`stellar_toolset_list` returns a bare array. The capability refusals and
`toolset.first_invoke_approval_required` are JSON-RPC errors, and the latter
carries the `approval_nonce` in its error data. Amounts are decimal strings with a
unit such as `"10 XLM"`, never JSON numbers; `stellar_pay` also accepts a raw
stroop integer string as `amount_in_stroops`. Asset is
`"native"`/`"XLM"` or `"CODE:GISSUER"`.

## CLI commands

The subcommand group is `stellar-agent toolsets` (plural). All four subcommands are
local and offline (no network calls, no chain signing) and print a JSON
envelope. `install`, `list`, and `run` read the installation's pin key from the
platform keyring; `install` mints it on the first install. Each prints its success and error envelopes on stdout. Exit code is `0` on success, `1` on any error. The toolsets root defaults
to the OS-conventional toolsets directory; `--toolsets-dir <PATH>` overrides it on
every subcommand.

### `toolsets install <PKG@VERSION>`

Installs a toolset from a local signed `.tar.gz` and runs the verification and
attestation pipeline.

Positional: `<PKG@VERSION>`: `<name>@<version>`, e.g. `balance-reporter@1.0.0`.

| Flag | Meaning | Req/Opt | Default |
|---|---|---|---|
| `--file <PATH>` | Path to the `.tar.gz` package. | Required | none |
| `--shasum <HEX>` | Expected SHA-256 of the package (64 lowercase hex chars). | Required | none |
| `--signature <HEX>` | Publisher ed25519 signature (128 hex chars / 64 bytes). | Required | none |
| `--publisher <G-STRKEY>` | Publisher ed25519 public key as a Stellar G-strkey. | Required | none |
| `--trust-set <PATH>` | Publisher trust-set file. | Optional | `<toolsets_dir>/trust.txt` |
| `--toolsets-dir <PATH>` | Toolsets root override. | Optional | OS-conventional toolsets dir |
| `--force` | Reinstall even if already installed. Also replaces a directory of the toolset's name that has no pin record. A file or a link of that name is never replaced. | Optional | `false` |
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

The success envelope reports `package`, `version`, and `attestation`
(`attested` / `overridden` / `not-required`).

### `toolsets list`

Enumerates installed toolsets and their declared actions as JSON. This is the
canonical scriptable enumeration; it is read from pin records, not parsed from
help text. A record that does not verify is skipped with a warning; before the
first install the list is empty. Each entry reports `name`, `description` (always empty; the pin record
stores no description), `capabilities`, `allowed_tools`, `version`, and `actions`
(the tool names reachable through the ungated matrix; gated tools such as
`stellar_pay_commit` are not listed here).

| Flag | Meaning | Req/Opt | Default |
|---|---|---|---|
| `--toolsets-dir <PATH>` | Toolsets root override. | Optional | OS-conventional toolsets dir |

```bash
stellar-agent toolsets list
```

### `toolsets run <TOOLSET-NAME> <ACTION>`

Runs the four-part capability enforcement check for a toolset action and resolves
the trusted registry tool it routes to. It does **not** execute the routed tool;
on success it reports `toolset`, `action`, the `routed_to` tool name, and a
`note` that execution is not wired in the CLI. Use the MCP surface for execution.

Positionals: `<TOOLSET-NAME>`: the installed package name (e.g.
`balance-reporter`); `<ACTION>`: the exact registry tool name granted by the
toolset's capabilities (e.g. `stellar_balances`).

| Flag | Meaning | Req/Opt | Default |
|---|---|---|---|
| `--toolsets-dir <PATH>` | Toolsets root override. | Optional | OS-conventional toolsets dir |

```bash
stellar-agent toolsets run balance-reporter stellar_balances
```

On enforcement failure the error envelope carries a `code` such as
`toolset.not_installed`, `toolset.pin_unverifiable`,
`toolset.content_digest_mismatch`, `toolset.unknown_action`,
`toolset.capability_not_declared`, or `toolset.tool_not_allowed`.

### `toolsets uninstall <PACKAGE>`

Removes an installed toolset's directory and pin record. Refuses if the toolset is
not installed. Uninstall reads no record: the toolset is installed when its pin
file exists, and the directory removed is the one named by the validated
requested package name (never a name or path read from the record). It refuses a
symlinked leaf and removes the directory and pin, so a toolset whose record does
not verify can be removed and installed again. Grants
approved for the removed package do not apply to a later install, including a
forced reinstall or an install after manual removal. Each install needs fresh
consent for its new identity.

Positional: `<PACKAGE>`: the package name (`[a-z0-9-]`).

| Flag | Meaning | Req/Opt | Default |
|---|---|---|---|
| `--toolsets-dir <PATH>` | Toolsets root override. | Optional | OS-conventional toolsets dir |

```bash
stellar-agent toolsets uninstall balance-reporter
```

## Error codes

| Code | Cause |
|---|---|
| `toolset.not_installed` | Named toolset has no pin record. |
| `toolset.pin_unverifiable` | The pin record does not verify under the installation's pin key (edited, written under another key, or carrying no authentication tag), or no pin key exists. Uninstall the toolset and install it again, or install it with `--force --allow-downgrade`. |
| `toolset.content_digest_mismatch` | The on-disk `TOOLSET.md` differs from the digest in the pin record, or cannot be read. Through MCP it arrives inside a `toolset.enforcement_error:` internal error. Reinstall the toolset. |
| `toolset.unknown_action` | Action does not resolve through the matrix (includes any signing tool named directly other than the two gated tools). |
| `toolset.capability_not_declared` | Resolved tool's capability is not in the toolset's declared set. |
| `toolset.tool_not_allowed` | Resolved tool is excluded by the toolset's `allowed_tools` narrowing. |
| `toolset.first_invoke_approval_required` | On standard testnet, a gated payment or rule-create commit has no current matching grant; returns an approval nonce for `stellar-agent approve --id <nonce> --profile <name>`. |
| `toolset.first_invoke_unavailable` | On a profile with mainnet protections, a gated payment has no current matching grant. Nothing was signed or queued, and nobody can approve a grant there. |
| `toolset.coordination_busy` | An install, uninstall, or grant writer holds a lock. Retry once that write ends. |
| `toolset.binding_mismatch` | The grant's attestation binding names another profile, or another chain than the profile's protection requirements. Refused before any lock, store, or clock read. At resolution, MCP returns it inside a `toolset.enforcement_error:` internal error; at the commit's recheck, as a business code. |
| `toolset.grant_invocation_mismatch` | The invocation or the protection requirements differ from the ones the grant was verified for. Invoke again to resolve under the current ones. |
| `toolset.grant_changed` | The installation changed, or the grant was revoked, replaced, or no longer verifies. |
| `toolset.grant_expired` | The clock reads at or after the grant's stored expiry. |
| `wallet.clock_error` | Either payment commit lease clock read fails. No lease is returned, nonce consumed, transaction signed, or transaction sent. |
| `toolsets.install_failed` | CLI `toolsets install` refused; the detail is in `error.message`. |
