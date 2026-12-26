# Approvals and audit

See [Mainnet configurations and scope](https://github.com/Soneso/stellar-agent-wallet/blob/main/docs/getting-started.md#mainnet-configurations-and-scope)
for build configuration, admitted operations, and exclusions.

The guardrail loop that sits between an agent's tool call and any signing or
network action: the policy engine, the operator-approval spine, attestations,
and the hash-chained audit log. This file is self-contained; for the MCP tool
surface that drives the simulate/commit handshake see [mcp-tools.md](mcp-tools.md).

## The model in one paragraph

Every gated tool/command invocation is evaluated by the active policy engine
before any signature. Reads the decision needs, such as the source account, can
run first. The engine returns Allow, Deny, or RequireApproval.
Two-phase MCP actions hold approval requests in a per-profile pending store.
On testnet, single-shot CLI signing paths refuse approval decisions with
`policy.approval_required`. On mainnet, full-mode CLI payment, claim, sponsored
creation, and trustline commands run the passkey ceremony for RequireApproval; see
[CLI signing coverage](cli-reference.md#signing-and-approval-coverage).
The SEP-43 transaction tools store a pending approval for a single payment,
path payment, account creation or trustline change. The repeat with `approval_nonce` signs after the owner approves.
The sign-only tool consumes the approval before it returns the signature, and
its `opaque_payload_signed` row records `require_approval`.
For MCP pay, create-account, trustline, and claim, simulation records pending
approval when either tool in the pair requires it. The response returns an
`approval_nonce`. The wallet owner runs
`stellar-agent approve --id <nonce> --profile <name>` out-of-band in a trusted
context, reads a wallet-controlled summary, and consents. The command records an HMAC attestation.
It binds the profile, chain, nonce, subject digest, local user, approval kind, creation time, expiry, and approver.
Mainnet attestations also bind the passkey presence receipt. The agent repeats the
call with `approval_nonce`, and the tool verifies the recorded attestation in
constant time before executing.
The nonce belongs to the agent alone: whoever sends it can release the approved
action once, and receives the signature of a SEP-43 call or the payload of an
x402 payment.
MPP prepare stops on a denial or error. Otherwise it records a request
if approval is required for prepare or `stellar_mpp_charge_commit`.
Its preview returns the nonce as
`authorization.approval_id`. After the operator approves that nonce, charge
commit reads the recorded attestation from the store.
Transaction submissions, signed authorizations, approvals, and explicit
key-management and lifecycle events enter a hash-chained audit log.
MCP balance reads and payment simulations produce no automatic invocation row.
Under V1, payment simulations can reconcile overdue reservations and deliver
owed accounting events.
`stellar-agent audit verify` checks the log for tampering.

Use these MCP pairs for agent payments, trustlines, and claims. The CLI serves
reads, setup, and operator ceremonies. An agent limited to MCP cannot approve
its own request. A process running as the operator's OS user holds the
operator's authority; the wallet does not distinguish it from the operator.
On standard testnet, CLI approval checks the local OS identity; it reads consent from
standard input or `--yes` and does not establish that a human confirmed. On
mainnet it refuses `--yes` and terminal input and runs the passkey ceremony.
Same-user processes can read keyring entries on Linux (Secret Service) and
Windows (Credential Manager). With the `headless-env` backend, any process that
can read `STELLAR_AGENT_HEADLESS_KEYRING_KEY` can decrypt every entry, on any
platform. See the
[trust model](../SKILL.md#overview) for the current limits.

## Conventions used across these surfaces

- Result envelope: `{ok, data, request_id}` on success, `{ok: false, error,
  request_id}` on failure, used by every command group including `profile`,
  `approve`, `audit`, `credentials`, and `toolsets`.
- Exit code: `0` on success, `1` on an error. Three `profile` commands add
  codes: `profile policy-check` exits `3` or `65`, `profile apply-fragment` exits
  `65` on a refusal, and `profile enable-mainnet --state` exits `3` when the
  enablement is absent.
- Amounts are decimal strings with a unit (for example `"10 XLM"`), never JSON
  numbers. Asset is `native`/`XLM` or `CODE:GISSUER`.
- `chain_id` is the CAIP-2 id, `stellar:testnet` (default) or `stellar:mainnet`.
- The `profile`, `credentials`, `approve`, and `audit` groups operate only on
  local state (TOML files and platform-keyring entries). None submits a
  transaction. Profile selection and enablement enforce explicit-selection and
  protection-specific prerequisites.

## The policy engine

Each gated invocation is evaluated before it signs. Three decisions:

| Decision | Meaning |
|---|---|
| Allow | The call proceeds. |
| Deny | The call is refused, carrying a typed reason with a stable wire code. |
| RequireApproval | The call is held pending an out-of-band operator approval. |

The engine in `[policy]` governs policy evaluation.
Default builds from this repository carry `mainnet-write`. Mainnet writes also need installation setup and sealed
authorization. Signing and submission independently verify authority. The
endpoint network binds every envelope signature. Reads retain their selection
and key-scope checks.

### Classic mainnet confirmation

Standard testnet pending-approval attestations use version 4: approval kind, creation
time, expiry, and the approver (the local operator or the remote operator
credential the listener verified); an approval recorded under version 2 or 3
needs fresh consent. Protected consent uses version 5 for an envelope subject
and version 6 for an intent digest subject. Both bind a verified WebAuthn
presence receipt from an approval credential in the owner-signed policy. `approval.attestation_invalid` covers missing coverage or
a mismatched subject. MCP reports failed approval proofs as
`policy.approval_required`.

Without a signed approval origin, mainnet and protected Stellar Testnet profiles use the localhost passkey page for local consent.
Both builds support this consent without granting transaction-signing authority.
Protected-testnet remote selection uses the verified current policy's signed origin and the shared protected remote admission checks.
Mainnet signed-origin consent retains its HTTPS listener.
Without a display, local protected consent refuses unless `--open-by-operator` prints the URL once without invoking an opener.
Local protected consent refuses `--yes` and `--no-open`. Mainnet remote consent requires a signed approval origin.
For mainnet with a signed approval origin, the HTTPS listener serves consent using an owner-pinned credential.
The CLI prints the signed approval link without opening a browser or requiring a display.
Ledger signing requires this passkey ceremony when the CLI policy requires approval.

Local protected listeners verify the current profile, signed policy, enablement and credential scope before binding.
The page displays the actual chain and redacted endpoint.
A localhost ceremony binds `127.0.0.1` and `[::1]` on one port before it
creates any token, serves the same session on both, and closes both together.
When either family cannot be held, the ceremony does not start.

CLI Allow grants policy authority for 600 seconds from evaluation, without a
passkey ceremony. RequireApproval runs a ceremony with its rule lifetime.
A mainnet RequireApproval rule sets `ttl_secs` from 1 through 86,400 seconds;
an unlisted approval escalation uses the default one-day lifetime.
The presence challenge retains its separate 120-second bound.
Pending browser pages show `Created <time>. Approve by <time> (in <duration>).`
Only pending protected consent pages that render an intent add `After approval, the action must run within <window>.`
The server renders the shorter of the entry lifetime and 900 seconds as whole minutes and seconds, such as `1 minute 40 seconds`.
Detail pages and consent pages without an intent show only the approval deadline.
Inbox rows that wait for a decision say `approve within` before the remaining duration.
A waiting row that cannot be approved, because its stored terms contradict each other, shows no duration.
Settled rows say `expired`, `approved`, `rejected` or `spent` instead.
Protected consent pages disable every available decision button after a final entry
outcome. Cancellation also disables them in a one-shot session.
Inbox cancellation shows the result and keeps Approve and Reject available for
a new ceremony. Disabled buttons have half opacity and a not-allowed cursor.
Retryable failures keep decisions available.
On a protected profile, classic MCP approvals expire at the shorter prepare/commit
lifetime, with Allow contributing 600 seconds. Both names need matching rules.
On a protected MCP server, Allow signs without an approval, and RequireApproval
needs a verified approval. A commit there evaluates both names, and the
stricter decision governs. For a direct standard testnet commit, its own rule decides, so
a commit rule needs its own `decision = "require_approval"` to require an
approval.

Authorization defaults to 120 seconds, bounded by approval expiry.
Minted authorization holds count against window headroom. Consumption,
invalidation, or expiry releases or converts them. Consumption is single-use
within retained history and checks the policy pin under the state lock.

On mainnet, CLI `approve` refuses `--yes` before store access in both builds
with `approve.yes_refused_on_mainnet`. Standard testnet approvals keep the CLI y/n
prompt, the local inbox, and the remote listener. CLI approval errors use
`approval.*` codes. Protected testnet refuses `--yes` with
`approval.presence_required`: consent requires a verified assertion from a
passkey in the owner-signed policy.

An approval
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
If recording fails after authorization consumption, the wallet keeps the
receipt and reports an unknown outcome. The same `business_id` returns the
stored outcome. Reusing the approval under another `business_id` returns
`policy.approval_consumed`. Check the receipt before retrying.
After authorization refusal, obtain fresh preparation and approval. Unknown
submission outcomes require reconciliation. Restart MCP after enablement or
policy signing; a stale binding requires restart.

### Noop engine

The policy boundary used when no full engine is configured. Behavior is fixed:

| Profile | Tool | Result |
|---|---|---|
| standard testnet | any except `smart-account multicall` | Allow |
| standard testnet | `smart-account multicall` | refused with `policy.engine_required` |
| protected | non-destructive (`destructive_hint = false`) | Allow |
| protected | destructive | refused with `policy.engine_required` |

A protected profile is a mainnet profile, or a testnet profile with
`protections = "mainnet-equivalent"`. A destructive tool on a protected profile
cannot pass the Noop engine. `stellar_toolset_invoke` is a destructive tool, so
this engine refuses it even when its action only reads.
`smart-account multicall` requires the V1 engine and refuses a Noop profile
with `policy.engine_required`. Newly minted profiles default to the V1 engine.

### V1 engine

Evaluates a signed policy document against typed Criteria. The document carries
an ed25519 owner signature over its canonical form; an invalid signature, or a
signature from a key rotated after signing, is rejected.
A policy without a `[signature]` table fails to load with a message naming `stellar-agent profile sign-policy --profile <name>` for the selected profile.
CLI `pay` and the other value verbs report a policy that fails its initial load, an unknown key included, as `policy.engine_unavailable`.
The message carries the loader's detail.
On that load, `trustline` reports `trustline.policy_engine_unavailable`, and `mpp charge` reports `mpp.state_unavailable`.
The MCP server does not start and logs the loader's detail.
CLI `pay`, `claim`, sponsored `accounts create`, `vault`, `trade`, and `trustline` load the policy again to record the submission before the send.
`trustline` reports a failure of that reload as `trustline.submit_failed`, and the others as `submission.record_unavailable`.

Evaluation is **first-match, default-deny**:

1. Rules are walked in declaration order.
2. The first rule whose match (tool name plus chain-id filter) applies is selected.
   The chain filter compares the rule's `chain` with the bound profile's chain,
   on the CLI and in the MCP server.
3. That rule's criteria run in order; the first failing criterion produces a Deny.
4. An escalation on an `allow` rule with no failing criterion returns `RequireApproval`.
   If all criteria pass, the rule's decision is returned.
5. If no rule matches, the call is denied (`no_matching_rule`).

A Criterion is one typed check. Amount checks include per-transaction caps,
approval-above thresholds, and per-period (windowed) caps. Other checks include
rate limits, asset allowlists, counterparty allowlists, and minimum-reserve guards.
Counterparty allowlists match classic accounts, contract accounts, asset issuers,
or resolved home domains. The `SEP10_IDENTITY` and `ONE_TIME_ADDRESS` kinds are
reserved and are not evaluated.
Bundle-level checks cover inner-count caps, aggregate caps, and rejection of
unrecognized inner shapes.
The home-domain-resolved guard requires a live cached binding for the
destination's on-chain `home_domain`.
The loader also accepts `quorum_satisfied`, `sep10_session_active`, and
`sep45_session_active`, but shipped CLI and MCP dispatch paths supply none of
their required views. A matched rule containing any of these criteria refuses
every call. The wallet keeps no login session, so no call can meet
`sep10_session_active` or `sep45_session_active`. These commands refuse a body
that holds one of the two: `profile sign-policy`, `profile enable-protections`,
`profile policy-check` without `--origin`, `profile policy add-counterparty` on a
signed policy, and `approve credential enroll --origin-from`.
Reserve, identity, and counterparty-cache criteria receive external state
through injected views; a missing required view refuses the call.

`approval_above` permits amounts at or below its threshold and requests
approval above it. It uses `asset` and `max_stroops`, with the same units and
asset matching as `per_tx_cap`. One XLM is 10,000,000 stroops.
The threshold must be positive and the rule's decision must be `allow`.
The threshold must be below every `per_tx_cap` on the same asset
in that rule. Invalid decisions or bounds fail the policy load, and the
loader's detail names the criterion and conflicting bounds. `profile sign-policy`
refuses such a body with `sign_policy.policy_body_invalid`.

The commit tool's rule is binding, so the example carries the criterion on both pay tools.
The threshold applies to its configured asset.
A payment in another asset passes it, as it passes `per_tx_cap`.
Single-shot tools and multicall refuse an escalation with their approval-required refusal.
The SEP-43 transaction tools carry the escalation of a single payment, path payment, account creation or trustline change to a pending approval.
A bundle is sized per inner transfer.

These payment rules allow up to 500 XLM without approval, request approval
above 500 XLM, and deny above 5,000 XLM:

```toml
[[rules]]
match = { tool = "stellar_pay", chain = "stellar:testnet" }
criteria = [
  { kind = "approval_above", asset = "native", max_stroops = 500_0000000 },
  { kind = "per_tx_cap", asset = "native", max_stroops = 5000_0000000 },
]
decision = "allow"

[[rules]]
match = { tool = "stellar_pay_commit", chain = "stellar:testnet" }
criteria = [
  { kind = "approval_above", asset = "native", max_stroops = 500_0000000 },
  { kind = "per_tx_cap", asset = "native", max_stroops = 5000_0000000 },
]
decision = "allow"
```

Omit `per_tx_cap` from both rules to request approval above 500 XLM without
a per-payment ceiling. Other failing criteria deny, including period caps.
The MCP payment tool stores the pending request with a reason naming
`approval_above` and its threshold. Operators approve through the CLI approvals
commands, terminal, inbox, or remote approver. On testnet, the CLI `pay`
command returns `policy.approval_required` and directs the caller to MCP. On
mainnet, full-mode CLI `pay` runs the passkey ceremony for the escalation.

`rate_limit` caps how many counted calls a rolling window holds:

```toml
criteria = [{ kind = "rate_limit", window = "1h", max_calls = 10 }]
```

`window` is `1m`, `5m`, `1h`, `1d`, or `1w`. `max_calls` is a non-negative
integer within the `u32` range. A call is denied with
`policy.deny.rate_limit_exceeded` when the window already holds `max_calls`
counted calls.
A submission counts when the wallet reserves it immediately before the send.
A standard testnet x402 or MPP payment counts when the wallet records its authorization,
before it signs. A protected x402 intent reserves headroom when it is minted and
records the debit when it is consumed.
A message signature, SEP-24 session, or Friendbot request of an MCP tool counts
after the checks of the call and before the key load or the request. Whatever
fails after that stays counted, such as a failed key load or an anchor that does
not answer.
The policy gate only reads the count, so simulations and read-only calls do not
count.
A call refused before its submission is reserved, its authorization is
recorded, or its key load or request starts does not count either.
A recorded x402 or MPP authorization stays counted when a later step fails,
such as signing or delivering the credential.
For standard testnet x402, initial primary endpoint identity, W-payee protocol, readiness,
and SEP-10 checks precede admission and consume no window budget on refusal; a
later post-admission identity, readiness, or simulation refusal retains admitted
spend. On mainnet, primary endpoint identity and readiness run before SEP-10 and
before the intent is minted.
A sent submission keeps counting after an endpoint report alone, including a failure on chain or a refusal at the send.
Timed exposure's accounting-expiry horizon starts with the later of its recorded execution bound and first local success observation. Add the longer of the admitted and stored windows, then retain any longer recorded accounting horizon. A queried window can lengthen counting only while the exposure remains open. Once every affected stored horizon has passed, accounting expiry removes the exposure from all windows; `total_budget` stays charged.
A reported ledger close time alone never backdates that horizon or releases spending.
Unlinked untimed exposure has no accounting horizon. Checked recovery cannot prove its non-inclusion. Its window entries stay counted until checked recovery proves inclusion or an operator clears them with `tx receipt clear --acknowledge --acknowledge-unbounded`. After checked inclusion, confirmed debit or fee records age out of their recorded windows.
Classified bound signed-intent window legs keep counting through witnessed ledger expiry plus their admitted window. Longer queried windows can extend that horizon. Timelock schedules also require a terminal witness.
Intents without an authenticated purpose or execution bound never close and count indefinitely.
Checked non-inclusion releases exposed window records; checked failure releases payment value but retains the native fee and call count, dated at the checked ledger close time.
Checked success keeps the debit and call count as confirmed records, which age out of their recorded window.
Operator overrides keep timed exposure through its horizon; neither clears nor accounting expiry release `total_budget` debits.
The classic envelopes the wallet builds on standard testnet carry no time bound. Their window charges count until an operator clears them with `tx receipt clear --acknowledge --acknowledge-unbounded`; `total_budget` stays charged after that clear. Classic mainnet envelopes
carry a deadline of at most 120 seconds, which bounds their horizon.
Requirements-aware classic preparation gives protected testnet a zero minimum time and a deadline 120 seconds after the common clock's whole Unix seconds.
The actual network passphrase, stored envelopes, and explicitly presented deadlines remain unchanged.
Staged pay and claim modes, build-only included, refuse at their entry.
The checked library can resolve and mint classic canonical transactions on
protected Testnet in both builds. Its canonical rebuild binds the checked chain,
fresh source sequence and current signed fee cap, and obtains one witness over
the final bytes. Canonical mint and attempt opening consume authority together;
they do not renew the original execution or grant end. The full modes of `pay`,
`claim`, `trustline` and sponsored `accounts create`, their MCP tools and both
x402 payment tools run on protected testnet in both builds.
The count is kept per profile and window, in the profile's window-state store.
Every `rate_limit` and `bundle_rate_limit` criterion of the profile with the
same window reads one shared count, whichever rule carries it.
Each criterion compares that shared count against its own `max_calls`.
A reservation that is still exposed also counts in the profile's other windows under the exposure rules above.
An open unlinked untimed reservation counts there until checked inclusion or its receipt clear.
A time-bounded one counts through the later of its own horizon and its accounting start plus that window's duration.
Classified bound signed-intent window legs count through the later of their admitted horizon and witnessed expiry plus the queried window.
A timelock schedule also needs its terminal witness, and an intent without an authenticated purpose or execution bound counts indefinitely.
A confirmed call counts only in the window it was recorded under.
`bundle_rate_limit` counts each inner call of a multicall bundle.

`minimum_reserve` counts the envelope fee with the debit. MCP pay/create-account/trustline/claim commits supply it, as do CLI `pay`, `claim`, sponsored `accounts create`, and `trustline` for the envelope they select. The required reserve is the account's reserve, sponsorship included, plus its selling liabilities, plus margin plus one base reserve for each trustline the call opens, two for a liquidity pool share trustline. A trustline the account read shows as held opens none, so removing it or changing its limit adds nothing; one the read cannot show counts as opened. The trustline commands judge the asset the transaction carries, the resolved `CODE:ISSUER`, whatever spelling the caller used. In a SEP-43 transaction, each operation sees the debits of the operations before it. The required reserve counts every entry whose reserve the wallet starts to pay, and each counts for every payment of the transaction, also for one that stands before it. A new trustline, a new data entry and a new offer count one base reserve each, and so does a signer or credit trustline the wallet sponsors for another account. A pool share trustline and an account the wallet sponsors count two, and a claimable balance one for each claimant. The active sponsor pays instead of the owner, so an entry another account sponsors adds nothing. A revoked sponsorship counts when its reserve passes to the wallet, for a claimable balance as ten. A removal frees nothing, because the account read does not show who sponsors an entry. For the same reason, a trustline that the transaction removes and opens again counts one. The wallet does not read data entries, so a change of an existing one counts one. In SEP-43 signing, the `stellar_trustline_commit` rule judges each wallet-sourced pool share `ChangeTrust` as its own trustline operation, with or without other operations, and one with a limit of 0 opens nothing. Its leg carries no asset, so an `asset_allowlist` on that rule refuses it with `policy.deny.asset_not_allowlisted`. A balance after the debit and fee below that requirement refuses with `policy.deny.minimum_reserve_breached`; equality passes. MCP classic preparation selects the fee before the policy gate, so its `minimum_reserve` check counts `total_fee_stroops`. Its paired commit check counts the encoded envelope fee and can refuse preparation on mainnet.

### Version 2 additions

The four criteria additions below and the signed top-level `engine` selector
require a `version = 2` document. A version 1 document refuses each criteria
addition with `<feature> requires policy version 2`. It refuses an `engine`
key as an unknown top-level key: `unknown key; the policy file accepts version,
scope, contract_transfer_max_fee_stroops, rules, signature, owner_rotation`.
The engine keeps the name V1
and evaluates both versions. Every nested value is signed.

- `counterparty_allowlist.unlisted` decides a debit to an unlisted recipient.
  `mode = "deny"` is the default. `mode = "approval"` returns
  `RequireApproval` with the reason `counterparty_allowlist: an unlisted
  recipient requires approval` and the default one-day lifetime.
  `mode = "budget"` allows within `per_tx_stroops` and `per_period_stroops`
  over `window`, in `asset` (default `native`). Both bounds are inclusive.
  Under effective protected requirements, mainnet or mainnet-equivalent testnet,
  excess requests per-payment approval with the same reason and lifetime as approval mode.
  Approved spending counts in full. Standard testnet refuses excess with
  `policy.deny.unlisted_budget_exceeded`.
  A debit in another asset keeps the counterparty denial.
- Approval and budget need `decision = "allow"`, and budget bounds must be
  strictly below the rule's matching hard caps. A rule carries one table.
  Tables in several rules must be equal, and then share one counter per asset
  and window. Listed payments add nothing to it. Approval never lifts a hard
  cap, rate limit, or total allocation. The spending summary reports
  `unlisted_exhaustion = "approval"` under protected requirements and `"deny"` under standard requirements.
  Classic and SAC spellings of one asset share that counter. Stored classic
  and SAC spellings keep their bytes and count together after hydration. Re-signing
  and restart preserve the rolling usage. Unlisted sums reject negative
  contributors and overflow; approval cannot bypass those checks.
- Only a verified unlisted debit reaches the mode. A missing destination, an
  unverified domain, or a gated inflow keeps the counterparty denial. First
  match still decides, and a later failing criterion of the same rule still
  denies.
- `total_budget` (`asset`, `max_stroops`, allow rules only) is an allocation
  that never renews. It is bound to the canonical asset and to the digest of
  the signed canonical bytes. `profile reset-window-state` keeps its usage. Excess
  refuses `policy.deny.total_budget_exhausted`, and approval adds no capacity.
- `balance_floor` (`min_stroops`) refuses unless balance minus reservations,
  debit, and fee stays at or above the floor. It needs an observation at most
  120,000 ms old and refuses `account.unread` or `account.stale` without one.
  Provisional evaluation skips it; strict evaluation does not.
  On testnet and mainnet, CLI `pay`, `claim`, `trustline`, and sponsored
  `accounts create` read the operating balance and reservations for a matched floor.
  Standard testnet pay and claim include build-only, sign-only, and submit-only routes.
  MCP pay, claim, create-account, and trustline preparations and commits also
  supply these facts. On standard testnet, direct commits select floors from their own rule.
  Toolset payment preparations and commits also select the outer invocation rule
  and share one observed source across their evaluations; on standard testnet, the early
  outer gate defers the floor, and the routed preparation and envelope commit
  evaluate the outer rule strictly against that source while the early
  outcome's approval and absolute end still apply.
  On a protected profile, commits consider both preparation and commit rules, and signing
  resolution binds the routed and outer first-rule floors under the mint lock.
  On a protected profile, the x402 tools also read the payer's balance and reservations.
  A matched floor refuses `account.unread` before comparing the balance
  while the window store lacks the native coverage marker. A complete CLI
  operation, an MCP preparation or commit, or authorized signing sets the marker
  at that refusal and can be repeated after 300 seconds. It can still refuse then:
  a higher retained minimum, a missing amount or too little balance. Build-only,
  sign-only and submit-only runs do not set it. The marker covers one
  profile and does not know what another profile of the same account signs.
  With usable observed facts and covered reservations, a breach refuses
  `account.floor_refused`.
- `memo_binding` (`bindings`, 1 to 64 distinct G destinations) requires the
  exact memo `kind` and `value` (`text`, `id`, `hash`, `return`, or `any`) on
  every debit to a bound destination or an M address over it. `any` refuses no
  memo. Missing or malformed memo facts refuse `policy.deny.memo_binding_mismatch`.

```toml
version = 2
scope = "profile:alice"
sequence = 1

[[rules]]
match = { tool = "stellar_pay", chain = "stellar:testnet" }
criteria = [
  { kind = "counterparty_allowlist", kinds = ["G_ACCOUNT"], allowlist = ["GAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAWHF"], unlisted = { mode = "budget", per_tx_stroops = 10_0000000, per_period_stroops = 50_0000000, window = "1d" } },
  { kind = "per_tx_cap", asset = "native", max_stroops = 100_0000000 },
  { kind = "total_budget", asset = "native", max_stroops = 1000_0000000 },
  { kind = "memo_binding", bindings = [{ destination = "GA5ZSEJYB37JRC5AVCIA5MOP4RHTM335X2KGX3IHOJAPP5RE34K4KZVN", kind = "id", value = "7" }] },
]
decision = "allow"
```

`profile sign-policy` gives a version 2 body the next sequence, so each
signing starts a new total allocation. Version 1 policies refuse `total_budget`, so a version 1 policy has no `total_budget` allocation.

A `HOME_DOMAIN` binding is evidence for one hour from its fetch. An entry
whose fetch time lies more than five minutes in the future counts as expired.
Expired entries satisfy neither the `HOME_DOMAIN` kind of
`counterparty_allowlist` nor `home_domain_resolved`. A policy that relies on
the `HOME_DOMAIN` kind needs `counterparty warm-up` on a schedule shorter than
one hour. Warm-up refreshes only the domains named in `counterparty_allowlist`
criteria that contain `HOME_DOMAIN`. A policy that uses `home_domain_resolved`
keeps each domain it relies on live with a scheduled
`stellar-agent counterparty refresh <domain> --profile <name>` per domain.

At the MCP boundary, account, strkey, and contract-id fields inside a deny
reason are redacted to first-five-last-five before crossing the wire. The tool
registry is fail-closed at startup: a duplicate tool registration or an
unrecognized policy-engine kind is a fatal error, not a silent fallback.

## The simulate / approve / commit handshake

For a signing-adjacent action the agent uses a two-call pattern across the MCP
tools, with the operator's `approve` step in between:

```
1. agent  -> *_build / *_simulate tool
              returns { ..., approval_nonce } and records a pending entry
2. operator: stellar-agent approve --id <approval_nonce> --profile <name>
              reads wallet-controlled summary, consents;
              the wallet records the attestation
3. agent  -> *_commit tool, with approval_nonce
              commit verifier recomputes + constant-time-compares, then executes
```

Step 1 returns the nonce instead of executing. Step 3 repeats it. The recorded
attestation binds the specific envelope, so it authorizes exactly one
transaction.

### What `approve --id <nonce> --profile <name>` returns

For a smart account rule proposal the response includes `approval_attestation`,
the HMAC blob (URL-safe base64, no padding) that `stellar_rule_create_commit`
takes. Every other kind omits the field, because its gate reads the recorded
consent, and prints
`Approved. Repeat the request, or tell your agent to go on.` on stderr.

The `approval_attested` row is written, or queued, before the approval is persisted. `audit`
is `"written"` when the command wrote it to the log. It is `"queued"` when a
running MCP server held the audit writer and the row
went to the audit outbox. The server appends it to the log before any process
loads a signing key for the approved action, unless the drain defers the batch;
a protected consumption then refuses. The command refuses and persists nothing
beside a process that does not drain the outbox (`audit.chain_key_unavailable`
with the sub-code `audit.writer_locked` in its message), and on any other audit failure.
A running MCP server also drains every cached keyed writer's outbox when it exits, except those marked for eviction.
It exits on client EOF, on SIGINT or SIGTERM on Unix, and on Ctrl-C, Ctrl-Break, or console close on Windows.
The exit drain waits at most two seconds for each writer's mutex.
The bound covers the mutex wait only, not the drain's filesystem and keyring work.
A writer still held keeps its rows queued for the next draining writer.
A second shutdown signal or console event during the shutdown wait or the drain exits at once with exit code 3.
Undelivered rows stay queued.

Queued success exits zero and includes `audit_code: audit.outbox_queued`; Written omits `audit_code`.
It returns immediately after persistence, without waiting for delivery.
Legacy queues commit a count and chain head; owner queues authenticate tagged rows and commit delivered batches.
Every mainnet approval kind enforces delivery: payment, which covers account creation, claim, trustline, and x402 payment.
An enforced kind additionally requires exact Delivered evidence before use.
For an enforced kind, recoverable delivery and evidence errors retry the existing grant without another ceremony.

```json
{"ok":true,"data":{"approval_nonce":"ABCxyzNonce","attested":true,"process_uid":"501","expires_at_unix_ms":1717000000000,"audit":"written"},"request_id":"..."}
```

## The approval spine

When the policy engine returns RequireApproval, the action is held in the
approval spine: a per-profile pending-approval store plus a cryptographic
attestation minted at approve time.

### The pending-approval store

A per-profile TOML file at `<approval_dir>/<profile>.toml` holding a flat list
of pending entries:

- A single exclusive advisory lock on a sidecar lock file is held for the
  store's lifetime; a second opener is rejected immediately
  (`approval.writer_locked`).
- Writes are atomic (write-to-temp then rename, with a parent-directory fsync);
  the file is created owner-only.
- Nonces are validated on load; malformed nonces are rejected. The cap counts
  4,096 distinct nonces across all retained payloads and recovery bindings.
  Expired pending, attested and rejected payloads are pruned without evidence. Consumed tombstones require independent durable evidence even after expiry.
  The default entry TTL is 24 hours.

Entry kinds: `X402Payment`, `PaymentSimulated`, `TrustlineSimulated`, `ClaimSimulated`,
`SignWithPasskey`, `RegisterPasskey`, `ToolsetFirstInvokeGate`, `TrustlineClawbackOptIn`,
`RuleProposalSimulated`, and `MppChargeSimulated`.
`Rejected` and `Consumed` record resolved requests and cannot be approved.

### What `approve` does

`stellar-agent approve --id <nonce> --profile <name>` loads the store and renders a
wallet-controlled summary of the pending action. For payments, trustlines and
claims the summary is decoded from the stored transaction envelope, the bytes the
attestation binds, and every value is rendered with control characters, line
and paragraph separators and Unicode format characters (category Cf) shown as
visible escapes, so the operator reads what is signed and memo text cannot
rewrite the terminal. An entry whose envelope does not decode or does not match
its stored digest, or an MPP charge whose shown terms do not match its
authorization fingerprint, or a rule proposal whose stored digest is not the digest
of what it shows, is shown as inconsistent and cannot be approved
(`approval.entry_inconsistent`). On standard testnet the operator confirms at the
terminal; the command then records the consent. On protected profiles no prompt runs, and
the command records the consent after a verified passkey assertion. Recording is one-shot: a nonce
that is expired, of the wrong kind, or already attested is rejected. Approval is
bound to the local user: the process uid recorded at create time is re-derived
at approve time and must match, so a different local user cannot consent on the
holder's behalf.

Per kind:

| Kind | What `approve` records |
|---|---|
| `PaymentSimulated` / `ClaimSimulated` / `TrustlineSimulated` | Refuses with `approval.entry_inconsistent`, before the consent row, unless the stored subject and envelope validate: a legacy subject binds the envelope hash; a canonical subject binds the stored intent digest. Then computes the HMAC attestation over that subject and persists it. Each commit tool accepts its own approval kind. |
| `TrustlineClawbackOptIn` | Computes a domain-separated HMAC over `(network, code, issuer)` and stores it; the trustline gate recomputes and verifies it. |
| `ToolsetFirstInvokeGate` | Builds and persists a time-boxed toolset grant, then consumes (removes) the pending entry. Does not set an attestation blob on the entry. |
| `RuleProposalSimulated` | The shared HMAC binds the versioned proposal digest over the account, network, chain and the full displayed rule. Approval recomputes it and refuses inconsistent terms; otherwise it persists the attestation and returns `approval_attestation`. The rule commit gate verifies it. Before spending, the commit drains the audit outbox, loads the signer, builds the manager, and runs the local install checks without taking a rule lock (leaving the approval unspent on refusal). It then records the spent approval in the active keyring backend beside the attestation key before rule locks, deadline-bounded baseline reads, signing, and RPC calls start, so restoring the pending store does not re-arm it and any post-spend refusal leaves it spent. The envelope approval gate rejects this kind. |
| `MppChargeSimulated` | Attests the prepared artifact hash under the profile and chain binding. |
| `X402Payment` | Verifies the stored payment subject, then computes the HMAC attestation over it and persists it. The subject binds the intent digest, the root invocation, and the home domain of an authenticated payment. |
| `Consumed` | Already resolved; cannot be attested again. |

`approve --id` and `approve serve` read the stored profile again before they ask for the key and before the consent row. Once it is protected, an ordinary approval refuses with `approval.presence_required`, also when its prompt or page was opened before.

For every kind the consent row is written first and is fatal: when it cannot be
written, nothing is recorded. The store entry is re-read under its lock just
before the row. An entry another process attested, rejected, or consumed since
validation is refused with `approval.already_attested`, `approval.rejected`, or
`approval.consumed`, and no row is written.

The CLI summary and both inbox detail pages show the profile name, CAIP-2 chain id, endpoint authority, and enrolled signer.
An enrollment placeholder appears as `(not enrolled)`.
Classic intent pages show `Fee cap per operation (stroops)` with the explicit
per-operation fee when chosen, otherwise the tighter profile or signed policy cap.
Contract payment intent pages show `Total fee cap (stroops)` and a separate
`Inclusion bid (stroops)` row.
Canonical summaries render the stored intent. A canonical claim labels its balance
ID, asset and amount as ledger-entry facts, and its claimant as the selected source
in that entry. Standalone `approve --id` and inbox consent show stored facts without
a witness read. The wallet checks them against the second endpoint before signing.
A mismatch refuses with `simulation.divergence`, preserving the operation and approval;
use a new business ID for changed facts.
Legacy payment, claim and trustline summaries decode the attested envelope.
The effective source is the operation source when the operation has one, otherwise the transaction source.
A SEP-43 transaction tool counts another source's operations only when that source's signer set lists the wallet key; this never makes a transaction of two or more operations approvable, and the approval binds the complete envelope.
A legacy envelope-only claim names the balance by ID, so its asset and amount
read `not part of the signed claim transaction`.
Every value renders control characters as visible escapes such as `\u{1b}`.
A canonical request whose stored intent or challenge envelope does not match its approval record is refused with `approval.wrong_kind` and renders no page.
A legacy request whose stored digest is not the digest of its stored envelope, a request whose envelope does not decode, an x402 payment whose invocation is not a token transfer, or one whose rule proposal digest does not match what it shows appears as `INCONSISTENT`, offers no approve action, and is refused with `approval.entry_inconsistent`.
Trustline summaries show the holder account, asset code, issuer, limit,
fee, and sequence number.
The CLI names the action `trustline change (ChangeTrust)`.
The CLI limit reads `unlimited`, `0 stroops (removes the trustline)`, or the exact
stroop count and decimal asset amount.
Both inboxes label it `TRUSTLINE` and offer `Approve trustline`.
The detail headline reads `Remove <code> trustline` for a zero limit and
`Add or change <code> trustline` otherwise. The issuer has its own row.

### The attestation

The attestation is an HMAC-SHA256 tag, keyed by the profile's attestation key
(which lives only in the platform keyring), over a length-prefixed canonical
input:

```text
mac.update(b"stellar-agent-approval-attestation:v2")
mac.update(u32_be(len(profile_name)))   mac.update(profile_name)
mac.update(u32_be(len(chain_id)))       mac.update(chain_id)
mac.update(u32_be(len(approval_nonce))) mac.update(approval_nonce)
mac.update(envelope_sha256)
mac.update(u32_be(len(process_uid)))    mac.update(process_uid)
```

Lengths count UTF-8 bytes, encoded as big-endian `u32` with saturation at `u32::MAX`.
The 37-byte tag has no length prefix or NUL terminator; the digest is 32 bytes with no prefix.
The tag separates this HMAC from every other use of the key.
The profile name and CAIP-2 chain id make a blob unverifiable under another profile or chain.
A layout change bumps the tag; blobs under one tag do not verify under another.
Standard pending approvals use version 4 of this input, under the tag `stellar-agent-approval-attestation:v4`: the fields above, then the approval's kind, creation time and expiry, then the approver.
Standard testnet MCP commits require version 4. Every other version refuses,
including protected version 5 and 6 consent retained after disabling protection.
Protected verification requires version 5 or 6.

The length prefixes prevent boundary-collision attacks. The `envelope_sha256`
slot binds the tag to the exact transaction envelope that will be signed. The
`process_uid` (numeric OS uid on Unix) gives cross-account-on-host non-replay: a
tag minted by one local user cannot be replayed by another.

For an ordinary approval, the MCP server recomputes the tag and compares it in constant time.
For a protected approval, it checks the proof against the durable record.
Switching to standard testnet cannot turn a protected approval into an ordinary one.
A live rejection returns `policy.approval_rejected`. An approval held
by a submission receipt returns `policy.approval_consumed`.

On a protected profile, a proof of another operation returns
`policy.approval_consumed`, and a repeated proof of a completed payment returns
`policy.approval_required`. A revoked approval returns `approval.revoked`. A
verified approval whose queued consent row has no exact Delivered evidence
returns `approval.consent_undelivered`.

On standard testnet, a live consumed approval returns
`policy.approval_consumed`. An entry whose stored payment destination is not a
canonical G or M address (classic payment) or C address (contract payment), or
whose payment recovery binding is inconsistent, returns
`approval.entry_inconsistent`.

Every other failure,
such as an expired, missing, or forged approval, returns
`policy.approval_required`, so a caller cannot probe which of those states a
nonce is in. The CLI `approve` path
surfaces distinguishable errors to the operator, who is the wallet owner.

The attestation proves the keyring holder ran `approve`, not that a human
clicked "yes" in an agent-controlled UI. An attacker who can write to the store
file can delete a pending entry (a denial-of-service nuisance forcing
re-approval) but cannot forge an attestation, because the HMAC key is in the
keyring, not the file. After the attestation key rotates, attestations
minted under the old key fail verification. Unattested pending requests can
still be approved under the new key.

### `approve` command reference

`stellar-agent approve --id <NONCE> --profile <name>`: state-changing (records an attestation or
a grant in the on-disk store).

| Flag | Required | Default / resolution | Meaning |
|---|---|---|---|
| `--id <NONCE>` | yes (this form) | none | The approval nonce from the agent surface's simulate/build response. |
| `--profile <NAME>` | no | `--profile`, then `STELLAR_AGENT_PROFILE`, then `default` | Profile whose attestation key and store to use. |
| `--yes` | no | off | Non-interactive auto-approve on a standard testnet profile. Bypasses the stdin prompt; the wallet-controlled summary is still printed for a visible record. For trusted automation and tests, not routine operator use. Mainnet refuses with `approve.yes_refused_on_mainnet`; protected testnet refuses with `approval.presence_required`. |
| `--open-by-operator` | no | off | Prints the local protected presence URL once without an opener. Standard testnet and signed-origin selection refuse it. Conflicts with `--yes`. |

On standard testnet the command prints the summary and prompts `Approve? [y/N]:`;
only `y`/`yes` (case-insensitive) consents, everything else (including empty
input, `n`, EOF) denies. Exits `1` when the nonce is unknown, expired, already
attested, created by a different local user, denied at the prompt, or on I/O
error. On protected profiles no prompt runs; the command waits for a verified passkey
assertion.

```bash
stellar-agent approve --id ABCxyzNonce --profile <name>
stellar-agent approve --id ABCxyzNonce --profile myprofile --yes
```

`stellar-agent approve revoke --id <nonce> --profile default` revokes an existing durable record.
Mainnet approval preparation in the CLI and MCP opens a durable approval record; testnet preparation opens none.
The command acts only on records that already exist.
The profile owner can revoke a pending record at any time, also after its waiting expiry, and consumed records inside execution, including after inbox collection.
The inbox's "Revoke approval" action requires an eligible pending entry and a live, unconsented pending durable record.
Local actions require a session, per-entry CSRF, session proof and matching entry identity.
Signed-origin actions also require a fresh assertion from a current-policy credential.
A consumed record is revoked inside its window whatever the state of its operation.
Revoked records, and consumed records whose window ended, return their view without writes or rows.
Revocation sets the record's closure time to the revocation time and preserves consent, every other clock, operation history and accounting.
A consent commit under a revoked record refuses with `approval.revoked`.
It prevents every later mint at the durable check: first mints, unused-carrier remints, the payment mint under a used SEP-10 message authorization, and the x402 payload-release mint under a used Soroban intent authorization.
An x402 payload-release authorization minted before it releases no payload.
It does not affect any other authorization minted before it, which keeps its lifetime, or submissions already sent.

The state commits before the `approval.revoked` row with event kind `approval_revoked`.
Rows contain the durable record's kind, nonce prefix and origin; signed-origin rows add a credential pseudonym.
Results contain no consent payload. Unknown nonces return `approval.not_found` and exit 1.
Success exits 0. The optional `--output table` prints escaped fields on separate lines and a refusal as `Error: <code> — <message>`.
While a running MCP server holds the audit writer, the row is queued in the audit outbox, the server appends it, and the result adds `audit_row: queued`.
A row that neither the log nor the outbox takes exits 1 with the code of that failure and states: "The approval record is revoked, but its audit row cannot be appended: {cause}. Retrying does not repair the audit row."
Retrying returns the revoked view without another facade call or audit append.

`stellar-agent approve status <approval-id> --profile default` inspects one approval
by its nonce and consumes nothing. It prints the JSON status view and exits `1`
on a typed refusal, such as `approval.unknown` for a nonce it holds no entry for.

`stellar-agent approve gc`: state-changing. Collects expired pending, attested and rejected payloads without evidence and
reports the count. Consumed tombstones require independent durable evidence. Any `--id` is
ignored. Evicting zero entries is a success.

| Flag | Required | Meaning |
|---|---|---|
| `--profile <NAME>` | no | Profile whose store to garbage-collect (same resolution as above). |
| `--include-consumed` | no | Also collects consumed payloads before expiry, with independent consumption evidence. |

`evicted_count` counts each removed payload once. Receipts, protected spent
markers and payment authorization state preserve replay protection outside
the pending file. `gc` accepts a receipt marked submitted and
approval-consumed, a protected nonce marker, authenticated durable Consumed state, or an
MPP authorization that is Authorized, ReceiptObserved or in a terminal state
(Settled, Failed, Refused, ExpiredUnresolved, AuthorizedWithheld or
Indeterminate). On standard testnet, it also accepts the protected time floor at or past the
expiry of a consumed x402 payment, rule, payment or trustline approval.
This shortcut requires authenticated absence of retained protected origin and no protected entry evidence. Every consumed tombstone without
that evidence remains, even after expiry.

```bash
stellar-agent approve gc --profile default
stellar-agent approve gc --profile default --include-consumed
```
```json
{"ok":true,"data":{"profile":"default","evicted_count":3},"request_id":"..."}
```

## Operator approval surfaces

The agent's job is the same regardless of how the operator consents: present
the `approval_nonce` from the simulate/build response, wait for the operator to
approve, then repeat the call with that nonce. Three surfaces exist for the operator side of that handshake:

- CLI, one at a time: `stellar-agent approve --id <NONCE> --profile <name>` (see the command reference), or
  `stellar-agent approve list --profile <name>` to enumerate every pending entry first
  (read-only; `--include-expired` also shows expired ones).
- Loopback web inbox: `stellar-agent approve serve` binds a local HTTP
  server and opens a browser to the pending-approval queue, so the operator
  clicks Approve/Reject per entry without running `approve --id <nonce> --profile <name>` per nonce.
  The browser opens through a private redirect file, so the launcher never
  receives the bootstrap URL. Approve and Reject require the session cookie,
  an origin-scoped session proof, and a CSRF value. The inbox session expires
  after 15 minutes without operator activity or 8 hours after bootstrap;
  background polling does not extend it, and the operator restarts
  `approve serve` for a new session.
- Remote approval: `stellar-agent approve serve --remote
  --confirm-remote-exposure` binds a TLS-protected listener reachable from a
  device other than the wallet host, authenticated by a registered WebAuthn passkey. Use it when the agent runs on a headless machine. Every approve or
  reject additionally requires a fresh passkey assertion bound to the exact
  entry.

Both inboxes approve only the request their page shows. When the pending
request changed after the page loaded, the approve is refused with
`approval.presence_changed` (HTTP 409) and nothing is attested; the operator
reloads the page and reviews the request again.

None of this changes what the agent does. The attestation also records who
approved: the local operator, a remote operator credential on standard testnet, or an
approval credential of the owner-signed policy on a protected profile. A protected commit
verifies the consent against the current signed policy. An approval from a
credential that policy does not list, or bound to another policy, returns
`policy.approval_required` and needs fresh consent. Revoking a remote operator
credential changes no protected approval. See
"The attestation" above. Setup for remote approval (the profile's
`[remote_approval]` block, enrolling a passkey via `approve operator enroll`,
the trust model, DNS requirements) is out of scope here; see
`docs/remote-approval.md` in the wallet repository for the full operator
guide.

The audit log records a remote decision on standard testnet under the event kinds
`approval_attested_remote` and `approval_rejected_remote`. A loopback decision
uses `approval_attested` and `approval_rejected`. At a signed origin, an approve
writes `approval_attested` with the origin `serve-remote` and the facts of its
passkey ceremony, and a reject writes `approval_rejected_remote`. Both remote kinds carry
`operator_credential_id_redacted`, a stable, non-reversible pseudonym for
which passkey credential consented (the first 8 hex characters of
`SHA-256(credential_id_b64url)`). Nothing else about the attestation or its
binding differs from a local approval.

## First-invoke gate vs. per-action payment approval

Toolset-routed payments use two distinct controls, and only one is suppressible.

- The first-invoke gate fires the first time a toolset uses a signing-adjacent
  capability with no matching grant. On standard testnet it queues a one-time
  `ToolsetFirstInvokeGate` entry. On a protected profile it refuses a payment with
  `toolset.first_invoke_unavailable` and queues nothing. Once the operator approves an
  entry, a time-boxed toolset grant is persisted
  (default TTL 30 days). Later invocations match the grant by toolset,
  installation, package version and digest, capability, destination, asset,
  amount range, and expiry. The grant suppresses only
  the first-invoke re-prompt.
- The per-action payment approval (`PaymentSimulated`) fires on a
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

## The hash-chained audit log

The MCP server acquires its audit writer when an operation needs it, such as a commit preflight before signing. MCP balance reads do not acquire it. Under V1, payment simulations can reconcile overdue reservations, acquire the writer, and deliver owed accounting events.

The registry normally caches the writer and holds its lock until process exit. A replaced-file refusal during acquisition marks the cached writer for eviction. After callers release it, the next acquisition drops it and checks the file at the path against the anchor. When the server exits, it drains the outbox of every cached keyed writer except those marked for eviction. It exits on client EOF, on SIGINT or SIGTERM on Unix, and on Ctrl-C, Ctrl-Break, or console close on Windows. A queued operator row then reaches the log at shutdown; a refused drain leaves it queued and is logged. The drain waits at most two seconds for each cached writer's mutex. The bound covers the mutex wait only, not the drain's filesystem and keyring work. A writer still held after two seconds is logged with its profile, and its rows stay queued for the next draining writer. A second shutdown signal or console event during the shutdown wait or the drain ends the process at once with exit code 3. Rows the drain did not deliver stay queued, as after a crash. The next draining writer appends them in order with their original timestamps.

A server holding that profile's writer blocks rotation or repair, even if the
operation that acquired it later fails.

A per-profile, append-only JSONL file records transaction submissions, signed
authorizations, approvals, and explicit key-management and lifecycle events.
MCP balance reads and payment simulations produce no automatic invocation row.
Under V1, payment simulations can reconcile overdue reservations and deliver
owed accounting events. The writer is a per-profile singleton holding an
exclusive
lock, appending with an fsync per line; a second opener is rejected. Files
rotate at a size bound with a fixed number of rotated files retained.

Each entry carries: a timestamp, the tool name, the chain id, the argument key
names (`arg_keys`), the envelope hash, the nonce id, the policy decision
(`allow` / `{"deny": "<code>"}` / `require_approval`), an optional decision reason, a
request id, the event kind, and the previous entry's hash. Argument values are
never logged; only their key names are. In a decision reason, a secret key becomes
`[REDACTED]`, an account keeps its first and last five characters, and a
transaction hash its first and last eight. The reason an operator gives
`profile halt`, `profile reset-window-state`, `profile reset-mpp-state`, or
`audit acknowledge-outbox-loss` is redacted the same way wherever it is
recorded or shown. The envelope hash is left intact (it is a SHA-256 digest
carrying no user data).

The log records `value_action_pending` before every
value-moving submit that runs with an audit writer (carrying the gate-sized
value legs) and
`keyring_key_written` on each `profile` command that writes a key and on
`counterparty rotate-hmac-key`. It records
`x402_payment_authorized`, with a passed cross-check witness when the payment
required one, before a signed x402 authorization leaves the wallet
in the RPC re-simulation. When that payment then fails, it records
`x402_authorization_withheld` with the same request id and a `failure_stage`
of `anchor_unavailable`, `resimulation`, `response_processing`, `encoding`,
`payload_release`, `terminal_approval`, or `release_record`. A failed exposure write counts as `response_processing` before signed re-simulation.
A failed release write counts as `release_record` after re-simulation. The wallet withholds the payment and retains the debit.
At `anchor_unavailable`, the signed
authorization stays in the wallet. On standard testnet, the admitted spend remains
recorded. The `x402_payment_authorized` rows record the governing Allow or RequireApproval decision, the payment value leg, network, scheme, any required witness, and `signature_expiration_ledger`.
The withheld row carries the same decision as its authorized row.
That ledger bounds the signed authorization's validity. On mainnet, three
consumption boundaries apply. The Message authorization of an authenticated
payment is consumed before the SEP-10 signature. The payment intent is consumed
before the signed simulation. The submit authorization is consumed before
payload release. MPP adds
`mpp_charge_authorized`, `mpp_authorization_withheld`, `mpp_receipt_observed`,
and `mpp_settlement_reconciled`. An `mpp_authorization_withheld` row records
`allow`, or `{"deny": "<code>"}` when the policy refused the charge. The MPP
rows carry only hashes, redacted references,
the exact policy-sized legs, and closed status labels, never a credential,
challenge, receipt, XDR, or signature.

`MppChargeSimulated` is a dedicated short-lived approval kind. It binds the
authorization fingerprint and prepared artifact hash. Every surface checks the
profile, payer, amount, token, recipient, and challenge expiry against the
fingerprint, and the network against its passphrase digest. A mismatch or
missing digests prevent approval with `approval.entry_inconsistent`.
For charges with a nonce, every commit checks the attestation and compares the displayed transport,
authority, target and simulated fee with the prepared charge. A mismatch returns
`mpp.approval_invalid`, including on a retry. The inbox labels the fee
`checked at commit`. The `approve list` output and the
local and remote inbox pages redact payer and recipient. The `approve --id`
prompt prints both in full, with the token contract. CLI and MCP record
a pending request when prepare and commit policy both succeed and either
requires consent.
Commit re-evaluates its own tool name against current state. An exhausted cap returns `policy.deny.per_period_cap_exceeded`.
The loaded policy document stays fixed for the server's lifetime.

Each entry's hash is computed over its own canonical JSON (with the previous-hash
field treated as empty) concatenated with the previous entry's hash, chaining
every entry to the one before it. The first entry of the very first file chains
off a fixed zero block; the first entry of each later file chains off the prior
file's rotation-handoff entry. Each file also carries a `root_hmac` sidecar
signing the chain root with the profile's audit key.

### The tip anchor

The chain and the per-file `root_hmac` sidecars verify a prefix of the log, so
restoring an older copy of the active file, or truncating it, leaves a log that
still verifies. The tip anchor closes that: for each log PATH the keyring holds
the active file's entry count, last-entry hash, and byte offset.

The anchor, the re-anchor counter, and the audit binding live in the keyring,
outside the log file. Anyone who can restore the keyring's own storage together
with the log can restore an older state. With a headless keyring backend these
entries are kept in a file on the same host. Anyone who can write that file can
restore older entries or delete one, which needs no key material. A deleted
binding is recorded again from the profile file at the next keyed use. A
deleted anchor is refused while anything shows it was written (see the table
below). Protected write readiness refuses a headless backend with
`network.protected_keyring_backend_unsupported`, because a restored copy of its
file can make a truncated log and its anchor agree.

MCP value-signing and commit/submit tools require the keyed audit writer for persisted and synthesized profiles, checking its anchor before signing on every acquisition.
CLI value-moving signing verbs require it for persisted profiles; `pay`, `claim`, and `accounts create` attempt a keyed open for synthesized profiles and can continue without a writer.
CLI `tx receipt clear` uses the same origin-aware check before mutation; synthesized profiles still refuse `audit.log_binding_changed` in all these paths.
Nine outcomes:

| Log versus anchor | Result |
|---|---|
| The file at the log path is not the one the process already has open | Refuses `audit.tip_anchor_mismatch`; the cached writer is dropped so the next call reads the path afresh |
| An anchor write in this process failed and its retry fails again | Refuses `audit.chain_key_unavailable` with `audit.tip_anchor_unavailable`, before the log is compared with the anchor |
| Exactly the anchored tip | Proceeds |
| Ahead of the anchor, anchored entry intact, and entry tags not in force or every tail entry validly tagged | Proceeds; the tail is absorbed and the anchor advances |
| Ahead of the anchor, entry tags in force, and a tail entry without a valid entry tag | Refuses `audit.tip_anchor_mismatch` with reason `unauthenticated_tail` |
| Behind the anchor, or the anchored entry is not at the anchored offset | Refuses `audit.tip_anchor_mismatch` |
| No anchor, and a recorded audit binding, a chain-root sidecar, or an `audit_tip_anchored` row in the file shows one was written | Refuses `audit.tip_anchor_missing`, naming the evidence |
| No anchor, file has entries, chain verifies, none of that evidence | Adopts the current tip and records `audit_tip_anchored { reason: adopted }` |
| No anchor, file empty, no chain-root sidecar | Proceeds; no anchor and no row until the first append |

Writers opened without the audit key append without moving the anchor. The
zero-config and read-only smart-account paths use them when the profile's audit
key does not load and the log shows no keying. An unkeyed open of a log that
shows keying refuses with `audit.chain_key_unavailable`. The CLI startup
advisory scans without a writer and acquires the profile's keyed writer only for
a finding. Its unkeyed fallback applies only to a persisted profile whose audit
key does not load and whose log shows no keying. The ahead-of-anchor case is the
ordinary one for appends without an anchor. Adoption records the active tip on
the first keyed use of a log that only unkeyed writers write. Keyed use also
requires the whole retained history to verify. An archive without a root tag
needs an operator history check and `profile rotate-audit-key` to re-sign it. A
log with keyed history first needs `stellar-agent audit bind-carriers --profile
<NAME>` with every wallet process stopped. An adoption writes its row only for a
non-empty file.

The anchor names a PATH, not a profile, so a changed `audit_log_path` or audit
key has an anchor coordinate of its own. The audit binding guards that change.

### The audit binding

For each persisted profile the keyring records the SHA-256 of its lexically
normalized `audit_log_path` and its audit-key coordinate, at service
`stellar-agent-auditbinding-<profile>`, account `default`. The first keyed use
records it from the profile file, once the audit key has loaded. Before the audit key loads, every keyed audit
writer compares the profile with the record:

| Record | Persisted profile | Synthesized zero-config profile |
|---|---|---|
| Absent | Records it and proceeds | Proceeds; records nothing |
| Equal | Proceeds | Proceeds |
| Different or unparseable | Refuses `audit.log_binding_changed` | Refuses `audit.log_binding_changed` |

The refusal names the profile and the remedy, never a path or coordinate. It
covers the value-moving verbs and tools, the read-only smart-account verbs,
`approve --id <nonce>`, `approve serve`, `audit verify --profile`,
`credentials add-passkey` (before its ceremony), `profile rotate-audit-key`,
and `profile reset-window-state`. It creates nothing at the path the profile
names. A command whose audit row is best effort skips the row and continues:
the other `profile` enroll and rotate verbs.
Not agent-recoverable: the operator establishes
why the profile changed, then runs `stellar-agent audit reanchor --profile
<NAME> --acknowledge-binding-change`. The zero-config profile has no profile
file, and `audit reanchor` loads only a profile file: restore the `default.toml`
that recorded the binding, or write one that names the log, then run the
reanchor.

The default `audit_log_path` derives from the OS data directory, which follows
`$HOME` and `$XDG_DATA_HOME`. Two profile files of one name in two data roots
that share one keyring bind different digests and refuse each other; set an
explicit `audit_log_path` there.

A rotation leaves the anchor on the outgoing file's handoff entry until the new
file's first append, so restoring the whole audit directory to an earlier
snapshot is refused rather than absorbed.

Keyed appends commit their in-memory state and retry the anchor once under the
sidecar lock. Plain appends stay best-effort. A submission recorded through the
pending row, the window-state reset, and an x402 payment require a current
anchor before and after their pre-action row. `audit.tip_anchor_unavailable`
refuses the send or the wipe while repair fails.
For an unexposed submission, an anchor refusal before receipt claiming writes
no receipt and no row. After the row, cleanup attempts reservation release,
a `value_action_failed` row and receipt removal, each best-effort and logged.
For an exposed intent, receipt claiming precedes the first anchor check.
Refusal retains existing records and attempts reservation recording, the
submitted mark and approval consumption. No send starts. A resend that the reservation's
duplicate check refuses after its row leaves that row open for the original
submission's settlement. On standard testnet,
an x402 refusal keeps the admitted spend. On a protected profile, a consumed payment intent
retains its debit after a later failure. A refusal before the signature
invalidates the open intent and releases its holds. After the signature, the
claimed intent stays charged until it is consumed or leaves the spending
windows.

Before the wallet mints a Message authorization, it checks the consumer,
verified policy and enablement, intent network, approval binding and lifetime,
and audit readiness. The Message record binds the home domain, web-auth domain,
server key, challenge digest, ephemeral key, policy, enablement, and captured policy or approval authority.
It reserves no value. Consuming the authorization returns a receipt. The
receipt carries the bound facts and owns the audit lease. It moves into the
payment proofs of the authenticated payment. The authenticated payment continues its used Message record with
one Soroban intent. The intent permits one payload-release child under the same
approval.

A minted Message record is open. Successful consumption makes it used.
Message consumption checks profile, chain and claim-store path before audit access or cleanup.
Those identity refusals and an unknown authorization record skip cleanup.
Other refusals attempt invalidation. An already settled record stays settled,
and shared cleanup can commit legitimate expiry maintenance. Failed cleanup
keeps the primary refusal and an open record's original expiry. Message consumption
also refuses an approval revoked after minting under the store lock.
Each reported primary authorization refusal emits one warn-level
`protected authorization refused` entry with `path` and `precondition`. The MCP
identity mapper does not log that refusal again. A failed cleanup after a
refused Message consumption emits `protected authorization cleanup failed`. It is
separate from the primary refusal.

On a protected profile, the tool consumes any pending approval after it consumes the release authorization.
A failed or absent pending-record consume withholds the payload. The
`payment withheld at terminal approval` prefix marks a refusal after the signed
re-simulation. The x402 tombstone's `tx_hash` contains the lowercase
final-envelope digest. The digest hashes the final envelope's base64 text,
rather than a chain transaction. `approve list` shows it as
`spent (X402Payment), payment digest <redacted digest>, outcome <outcome>`.

For a consumed MPP approval, `tx_hash` holds the charge digest: the SHA-256 that the approval's attestation covers.
It is not a transaction hash either. The commit writes it before it signs, so the outcome is `unknown`.
Whether the charge is paid is in `mpp authorization status`.
`approve list` shows it as
`spent (MppChargeSimulated), charge digest <redacted digest>, outcome unknown`.

For `audit.tip_anchor_unavailable`, restore keyring access and retry. A live
writer repairs the anchor value it still owes; an honest same-generation tail
is absorbed at keyed acquisition. A mismatch requires the acknowledging repair.
The audit verbs `profile rotate-audit-key`, `audit reanchor`,
`audit bind-carriers`, `audit acknowledge-outbox-loss`, and `audit verify`
report a keyring refusal on this state under the keyring's `auth.*` code, such
as `auth.keyring_platform_error`. Any other store failure keeps this sub-code.
On those verbs this sub-code means a value the keyring holds for the log, the
anchor or a companion entry, is unusable, not that the keyring is unreachable.
Report it to the operator.

An outage covering both the handoff and first new-file anchor leaves the anchor
on the pre-handoff tip. After process exit, open and verify report a mismatch
on the honest log; investigate and use `audit reanchor` to recover.

Retention keeps ten archives plus the active file when pruning succeeds. Before
each deletion, `<log>.pruned` records the successor's seed, the outgoing file's
seed, and a count of pruned files. A keyed writer signs that marker.
`audit verify` uses the marker to walk retained history and reports
`pruned_prefix`; it refuses edits and deletions beyond that boundary.
A keyed writer verifies every retained chain, bridge, root tag, entry tag and
prune seed at open and every keyed acquisition. A failed check refuses
value-moving verbs with `audit.chain_key_unavailable`, whose detail sub-code is
`audit.history_unverified`. Readers check the oldest
file's first link against that same seed, authenticating the marker when keyed.
Each keyed acquisition reads every retained file. An archive without a
chain-root tag refuses keyed use until the operator checks the history and
runs `profile rotate-audit-key` to re-sign every file. An
interrupted deletion keeps its outgoing seed available for verification. The
writer prunes after the new active file exists, and a prune never fails the
rotation. It deletes only archives of one fully validated chain that ends at
the archive just rotated: every archive opens as a regular file within a read
budget, every entry chains from the one before it, under a keyed writer every
archive's first entry carries a chain-root tag that verifies under its key, and
the just-rotated archive matches the seed and handoff the writer holds in
memory. The oldest archive must chain from the seed the marker records for it,
or from the zero seed when none exists; `audit verify` reads that start by the
same rule. A log whose oldest archives or marker were removed outside the
writer stalls pruning until the operator moves it aside and runs
`audit reanchor --acknowledge-rollback` on a new log. A planted, edited, split,
unreadable, or oversized file in that range stalls pruning until it is removed.
The writer names each archive so it sorts after every existing one, also after
the clock is set back, so a sibling placed under a later name precedes the next
archive and stalls pruning too. An append whose row exceeds 1 MiB refuses with
`audit.row_too_large` and never writes the row. A rotation handoff is always
its file's last entry, keyed or unkeyed, and a rotation never renames over an
existing file. A keyed open writes a missing chain-root tag for a file its
anchor proves from byte 0 or that it adopts; an anchored file that fails the
proof refuses with `audit.tip_anchor_mismatch`.
A marker that does not parse, does not authenticate, or names neither
boundary, a failed marker write, or a failed removal also stops the prune.
Every stop logs a warning and keeps excess archives in place. Past 21 rotated
files, `audit verify` refuses with `audit.too_many_rotated_files`, and a writer
open carries that code as its detail sub-code.

Receipt-clear lookups walk retained files newest first, and a match leaves
older files unvisited. Each visited file's own chain is verified; in a log
with no archives the first row must chain from the zero hash. The settlement
lookup answers from an index the writer keeps of each envelope hash's latest
settlement row. With a complete index, an unchanged file listing, and an
unchanged tip, fresh or settled bytes read no row file. An owed hash reads
its one pending row. Building the index walks at most every retained file,
newest first, and a keyed writer builds it from the verification walk of
each acquisition. Any listing change outside the writer discards the index,
and a missing, replaced, or shortened active file refuses through the walk.
The eleventh rotation deletes the oldest archive. Callers hold the writer guard
during settlement and clear lookups. Accounting delivery retains it through
append and acknowledgement. For an ordinary testnet target, `tx status` and
`stellar_transaction_status` acquire the writer only to deliver an
unacknowledged accounting event. Checked recovery and receipt repair
also take it for mainnet and protected testnet targets. A receipt projection that is owed alone
completes without the writer. When the writer cannot be acquired or the
retained history does not verify, both still render their answer. The refusal
is logged at WARN, and the obligation stays owed. No recovery decision runs then: an attempt without a checked decision answers
`chain_status: UNKNOWN` and `record.reservation_open: true`, and
`recovery.refusal.code` names the writer refusal, such as
`audit.chain_key_unavailable` for a writer another process holds. Where the profile has an audit writer, `tx receipt clear` refuses with the verifier's
code, such as `audit.chain_broken` for a broken chain, and keeps the receipt.

The anchor is written after the entry it covers is fsynced, so it is not
continuous in time. Three states, differing in kind:

- Lagging: between an entry's fsync and its anchor write, the anchor names
  the previous entry of this file. A rollback to that entry or later is
  absorbed; anything earlier is still refused. The anchor retries once
  immediately, then on the next append or keyed acquisition. After process
  exit, rollback to the previous anchor silently loses the unanchored tail.
- Off, nothing anchored yet: until the first keyed append on a log path (a
  new profile, or a log without an anchor). Adoption takes the file
  as it finds it. A changed `audit_log_path` is refused by the audit binding
  until it is acknowledged.
- Off, freshly rotated file: from a rotation until the first append into
  the new file is anchored. Any prefix of that file is accepted if it chains
  from the archive's handoff.

Entries already in an archive stay guarded in all three.

The anchor alone does not detect forgery. The entry-to-entry chain hash is
unkeyed, so an appended well-formed entry moves the tip forward, exactly as an
honest append does. The anchor detects rollback, truncation, and substitution,
within the keyring scope stated above. The entry tags detect appended forgeries:
a keyed writer stores an `entry_tag`, an HMAC over each entry's hash under a key
derived from the audit key, and the first keyed acquisition appends
`audit_entry_tags_started`. Past that row an entry without a valid tag is
refused by keyed writers (`audit.tip_anchor_mismatch`, reason
`unauthenticated_tail`) and by `audit verify --profile`
(`audit.entry_tag_invalid`), and the readers stop at the writer's verified tip.
Code that can read the audit key, rows before the boundary row, `audit verify`
without `--profile`, and zero-config logs stay outside that check. A writer
without the audit key refuses a log that shows keying with
`audit.chain_key_unavailable`.

Recovery from a mismatch is `stellar-agent audit reanchor --profile <NAME>
--acknowledge-rollback`, with `--acknowledge-unauthenticated-tail` for an
unauthenticated tail. Recovery from a changed binding is the same verb with
`--acknowledge-binding-change`. Not agent-recoverable: the operator has to
establish why the log or the profile changed before accepting it.

### Fail-closed on an unminted audit key

`profile init` creates the audit chain-root key. MCP value-signing and commit/submit tools require the audit writer for persisted and synthesized profiles before signing-key access or submission.
CLI value-moving signing verbs require it for persisted profiles.
If the key was never minted (run
`stellar-agent profile rotate-audit-key <name>`), the verb refuses
`audit.chain_key_unavailable` instead of signing unaudited. This applies on
both policy engines. The submission recorder writes the `value_action_pending`
row above before the send, and a confirmed submission it records writes no
further value-action outcome row.
Read-only tools and the simulate steps of two-phase verbs never reach
this pre-flight. `smart-account rules verify-pins`, `smart-account signers list`,
and `smart-account signers refresh` record audit rows, so they reach it without loading a signer.
With no named profile or `default.toml`, `pay`, `claim`, and `accounts create` use a synthesized testnet profile.
It attempts keyed audit acquisition and tolerates an unavailable key or writer.
A changed audit binding still refuses with `audit.log_binding_changed`.
A profile named through `--profile` or `STELLAR_AGENT_PROFILE` whose file does not exist is refused outright. The
four sign-only tools (`stellar_sep43_sign_transaction`,
`stellar_sep43_sign_auth_entry`, `stellar_sep43_sign_message`, and
`stellar_sep53_sign_message`) run the same pre-flight. Each records an
`opaque_payload_signed` row when the signature is produced. A transaction or
auth-entry row carries the allowed payment legs. An auth entry has no
approval flow: an approval requirement of its tool rule or of the pay rule
refuses with `policy.approval_required_unsupported`.

### `audit verify` command reference

`stellar-agent audit verify <LOG_PATH>`: read-only. Walks the log oldest-first,
follows rotation manifests across rotated files, and verifies the hash chain end to end. Each entry's recorded previous-hash matches the recomputed prior-entry hash. Each file's first entry chains correctly across the rotation boundary. Each rotation handoff names the actual next file (defeating file-substitution).
When `--profile` is supplied it also verifies the chain-root HMAC sidecars and
the entry tag of every entry from the boundary row on; without it, only the hash
chain is checked, and `hmac_verified` and `entry_tags_verified` are `false`.
`hmac_verified` covers each file's first entry only. `entry_tags_verified` is
`true` when tags are in force and every entry past the boundary carries a valid
tag; `entry_tags_boundary` names the newest keyed start row as
`{file, line, kind}`, or is `null`. A missing or wrong tag exits `1` with
`audit.entry_tag_invalid`. `anchor.status` `"verified"` means the anchored entry
is intact at the anchored offset and the file ends at or past it; entries past
the anchor are authenticated only when `entry_tags_verified` is `true`.

The tip anchor is checked only when `--profile` is supplied and `<LOG_PATH>` is
the log that profile configures, since the anchor names a path. Every other case
reports `anchor.status` as `"not_checked"` with the reason and still verifies the
chain in full. The check applies the same rule the writer applies, including
proving the anchored entry is still at the anchored offset, so a longer
internally consistent log that does not contain it refuses rather than passing on
length alone. With `--profile` the profile's audit binding is read and never
written: a changed or unparseable binding exits `1` with
`audit.log_binding_changed`.

| Argument | Required | Meaning |
|---|---|---|
| `<LOG_PATH>` (positional) | yes | Path to the audit log file. |
| `--profile <NAME>` | no | Profile whose chain-root HMAC key verifies the sidecars. |
| `--output <FORMAT>` | no | `json` (default), or `table` for one `name: value` line per field. |

Default log path by OS:

| OS | Path |
|---|---|
| Linux | `${XDG_DATA_HOME:-$HOME/.local/share}/stellar-agent/audit/<profile>.jsonl` |
| macOS | `~/Library/Application Support/Soneso.stellar-agent/audit/<profile>.jsonl` |
| Windows | `%LOCALAPPDATA%\Soneso\stellar-agent\data\audit\<profile>.jsonl` |

On Unix, the command refuses to verify a log whose parent directory is owned by
a different user (such a directory could be used to substitute files or
sidecars). Exits `0` when the chain is intact, `1` on any integrity violation, a
path-contract failure, or an I/O error. Verification failures use a closed set
of wire codes, for example `audit.chain_broken`, `audit.rotation_gap`,
`audit.hmac_mismatch`, `audit.entry_tag_invalid`, `audit.tip_anchor_mismatch`,
`audit.tip_anchor_missing`, with line and file detail kept out of the code.
Warnings `entry_tags_absorbed`, `entries_quarantined`, and
`entry_tags_rekeyed_at_open` report rows the boundary absorbed, rows a repair
quarantined, and a rekey a keyed open appended.

A `pruned_prefix` warning reports `first_file`, the oldest file walked, and
`pruned_files`, the count in `<log>.pruned`. The marker seeds that file's first
entry and is authenticated when an audit key is supplied. Verification checks
every retained entry and bridge, and the warning leaves the verdict successful.

`outbox_pending` counts complete queued consent, rejection, revocation, halt, and resume lines. With `--profile` and the profile's log path, verification checks the keyring commitment under the outbox lock after the chain walk. A missing or changed committed prefix, or a complete line past it, fails with `audit.outbox_rows_missing`; a held lock fails with `audit.outbox_busy`. Verification authenticates tagged rows, owner state, and both evidence files under the stored key. An unusable row, or an outbox that is not a regular file or is over the read limit, fails with `audit.outbox_unusable`. Unusable evidence fails with `audit.outbox_evidence_unusable`. The outbox lock is taken through the carrier record, so the check also fails with `audit.carrier_replaced`, `audit.carriers_unbound`, or `audit.carrier_identity_unavailable`. It fails with `audit.outbox_rows_missing` when the retired generation's watched owner state or legacy commitment changed. Under owner state, a dropped tail of queued rows that carry no reference, such as halt and resume rows, passes this check. Without a profile, no commitment is checked. The separate count inspection can report `outbox_torn_tail`, `outbox_unparseable`, or `outbox_unreadable` warnings.

An `outbox_loss_acknowledged` warning names each loss acknowledgement's file, line, `expected_rows`, and `found_rows`. It leaves the chain verdict unchanged.

```bash
stellar-agent audit verify ~/.local/share/stellar-agent/audit/default.jsonl --profile default
```
```json
{"ok":true,"data":{"entries_verified":42,"files_walked":2,"hmac_verified":true,"entry_tags_verified":true,"entry_tags_boundary":{"file":"default.jsonl","line":3,"kind":"audit_entry_tags_started"},"per_file":[],"warnings":[],"audit_writer_degraded":false,"anchor":{"status":"verified","reason":null},"outbox_pending":0},"request_id":"..."}
```

### `audit reanchor` command reference

`stellar-agent audit reanchor --profile <NAME>` with `--acknowledge-rollback`,
`--acknowledge-binding-change`, or both: the only way out of an
`audit.tip_anchor_mismatch`, `audit.tip_anchor_missing`, or
`audit.log_binding_changed` refusal.
Operator-only; an agent must never run it on its own initiative, because it
accepts a log or a profile change that may have been tampered with.

| Argument | Required | Meaning |
|---|---|---|
| `--profile <NAME>` | yes | Profile whose configured log path identifies the anchor. |
| `--acknowledge-rollback` | per the matrix below | Accept the log's current tip as authoritative. |
| `--acknowledge-binding-change` | per the matrix below | Accept a log path or audit key that differs from the recorded binding. |
| `--acknowledge-unauthenticated-tail` | with an unauthenticated tail | Keep the entries past the last authenticated entry and quarantine them. |

| Recorded binding | Current path's anchor | Flags required | Rows appended |
|---|---|---|---|
| Equal or absent | Any | `--acknowledge-rollback` | `rollback_acknowledged` |
| Changed or unreadable | Agrees, or absent without prior anchoring evidence | `--acknowledge-binding-change` | `binding_changed` |
| Changed or unreadable | Disagrees, cannot be parsed, or absent with prior anchoring evidence | Both | `rollback_acknowledged`, then `binding_changed` |

In every row, an active file that ends in entries without a valid entry tag, on
a log whose tags are in force, also requires
`--acknowledge-unauthenticated-tail`. The command appends
`audit_entries_quarantined` directly after those entries, before its other
rows, lists `unauthenticated_tail` first in `acknowledged`, and reports
`quarantined_rows`; readers skip quarantined entries. Without such a tail the
flag is ignored. A tail ending on a rotation handoff without a valid tag
refuses with `internal.unexpected_state`, whose detail begins
`audit.reanchor_failed` and names the line to remove.

The first row covers a disagreeing anchor and a missing one
(`audit.tip_anchor_missing`). In the binding-changed rows an absent anchor
disagrees when a chain-root sidecar or an `audit_tip_anchored` row shows prior
anchoring. Without evidence it agrees.

A flag the matrix does not require is ignored. A missing flag changes nothing
and exits `1` with `validation.acknowledgement_required`, naming the flag. With
the required flags it replays the whole log and refuses a broken chain. It then
writes the current tip, bumps the current path's re-anchor counter once, and
appends the rows, each carrying that count. `rollback_acknowledged`
names the superseded anchor; `binding_changed` names the old path's anchor, or
none when the record was unreadable. The new binding is stored last, and an
absent binding is recorded after a rollback repair. Recovery takes all three
audit carriers with immediate try-locks and refuses with `audit.carriers_busy`
when any is held. Stop an MCP server that holds that profile's writer before a
rollback repair. A binding change needs
no stop: a server running the edited profile refuses before it opens the new
path, so it holds no lock there. A server still running the old profile refuses
after the acknowledgement until it restarts.

Queued consent, rejection, revocation, halt, and resume rows follow the repair rows and are counted in `outbox_drained`. A drain refusal leaves the repair in force and exits `0`. It omits `outbox_drained`, since every queued row stays queued, and lists the refusal under `warnings`: `audit.outbox_unusable`, `audit.outbox_busy`, `audit.outbox_rows_missing`, or the condition an append refused on, such as `audit.io_error`.

```json
{"ok":true,"data":{"profile":"default","previous_anchor":"42:18104","current_anchor":"39:16820","reanchor_count":1,"acknowledged":["rollback"],"quarantined_rows":0,"recorded_binding":"equal","previous_binding_anchor":null,"outbox_drained":0},"request_id":"..."}
```

### `audit acknowledge-outbox-loss --profile <NAME> --reason <TEXT>`

Operator-only recovery for `audit.outbox_rows_missing`; an agent must not run it on its own initiative.
Stop the process holding the profile's writer and inspect the queued rows first.
`--reason` is required, non-empty, and recorded with the audit string bound.

The command checks the tip anchor, checks that the loss holds and, when the committed prefix is intact, that every committed row parses and is an operator row.
It records `audit_outbox_loss_acknowledged` with the number of approvals and grants it removes next.
It then removes from the approval inbox every unexpired entry that holds an attestation or a recorded passkey assertion and is neither consumed nor rejected, and revokes every toolset grant.
A run that stops before the removal is complete leaves the loss in place: a rerun records it again with what is still present, then completes the removal.
It writes no `revoked` state to a durable mainnet approval record.
A mainnet consent whose queued audit row was lost still cannot authorize: before a signing key loads, the commit requires the row's exact Delivered evidence and refuses with `approval.consent_undelivered`.
It appends the committed prefix when it is intact and nothing otherwise, resets the commitment, and empties the outbox, discarding every other line.
Under owner state, it appends the authenticated prefix, stores the owner item, and publishes the next generation line.
A watch-only loss leaves the active queue unchanged.
Approve affected actions again to record fresh consent.

The result contains `profile`, `expected_rows`, `found_rows`, `drained`, `discarded`, `revoked_approvals`, and `revoked_grants`; `discarded` counts the complete lines dropped without being appended.
A change to the retired generation's watched state is a loss, reported after any loss in the active queue.
For a legacy commitment, `expected_rows` and `found_rows` are its counts at retirement and now.
For an owner-state watch, `expected_rows` is the selected count at retirement and `found_rows` is zero.
Acknowledgement resets the watch to the observed state.
The watch reads stored state, not the retired file; unreserved keyed appends need not change it.
No loss returns `audit.outbox_loss_not_found` without an acknowledgement, and a log rolled back behind its tip anchor returns `audit.tip_anchor_mismatch`. Recovery takes all three audit carriers with immediate try-locks and refuses with `audit.carriers_busy` when any is held.
An intact committed row that does not parse, or that is not an operator row, returns `audit.outbox_unusable` before anything is revoked or written.
A row that cannot append leaves the queue and commitment in place for inspection and retry.

```bash
stellar-agent audit acknowledge-outbox-loss --profile default --reason "Queue inspected; fresh approval required"
```

### `audit bind-carriers`

```bash
stellar-agent audit bind-carriers --profile <NAME>
```

Stop every wallet process before this operator-only command. It takes all
three audit lock files with one try-lock each and refuses with
`audit.carriers_busy` when any is held. It verifies the committed rows and
the tagged rows after them, authenticates the evidence image, and copies the
rows into a new outbox generation. It appends `audit_carriers_bound`,
records all three carrier identities in the keyring, and renames the old outbox
to `<log>.outbox.retired-g<G>`, or to `<log>.outbox.retired-g<G>.<n>` when an
earlier binding already used that name.
The result contains `profile`, `generation`, `carried_rows` and `retired_file`.
`retired_file` is the retired file's name, or `null` when the log had no outbox
file. When a retired file exists, keep it while investigating stale holders.
A log with keyed history refuses keyed use with `audit.carriers_unbound` until
this command runs once; a log without keyed evidence enrolls at its first keyed
open. One run per keyed log is enough. Every later run on a bound log binds
again: it advances `generation`, retires the current outbox under the next
`retired-g<G>` name, and appends another `audit_carriers_bound` row. Replaced
carriers refuse with `audit.carrier_replaced`. A staged
generation refuses with `audit.carrier_binding_incomplete`; rerun this command
to finish it.
A `v0.1.0-alpha.13` build cannot open the log after this command, because it
does not know the `audit_carriers_bound` row. The first keyed open of this
build writes an `audit_entry_tags_started` row, which alpha.13 does not know
either.

## The governance loop end to end

1. The agent surface evaluates an action against the policy engine. An action
   needing operator consent records a pending approval and returns its nonce
   instead of executing.
2. The wallet owner runs `approve --id <nonce> --profile <name>` in a trusted context, reads the
   wallet-controlled summary, and consents. The command records an attestation or a toolset grant.
   Pending-approval attestations bind profile, chain, nonce, subject digest, local user, approval kind, creation time, expiry, and approver.
   Mainnet attestations also bind the passkey presence receipt.
3. The agent surface verifies the attestation and executes. The commit writes its transaction audit events to
   the hash-chained audit log.
4. The operator periodically runs `audit verify` with `--profile` to confirm the
   hash chain, the chain-root HMAC sidecars, and the tip anchor are all intact.

## Key rotation that backs the loop

Rotation subcommands generate a fresh 32-byte secret from the OS CSPRNG and
atomically replace one keyring entry the profile names. The raw bytes never
leave the keyring, are never logged, and are never returned. Rotation is not
reversible; each one invalidates material minted under the old key. Each takes
the profile as either a positional `<NAME>` or a `--profile <NAME>` flag
(exactly one).

The policy-file owner key is not rotated here. It is enrolled with `profile enroll-owner-key` (public key stored) and used by `profile sign-policy`. The rotation subcommands below mint 32-byte HMAC keys.

| Subcommand | Key kind | Effect on outstanding material |
|---|---|---|
| `profile rotate-attestation-key <NAME>` | 32-byte HMAC | Attestations minted under the old key fail verification; re-run the simulate-and-approve round trip for them. Unattested pending requests can still be approved under the new key. |
| `profile rotate-audit-key <NAME>` | 32-byte HMAC | Re-signs every existing per-file chain-root sidecar with the new key; `audit verify <LOG_PATH> --profile <p>` stays green across the rotation and the old key stops verifying; the response carries `sidecars_resigned`. Takes the audit writer's exclusive lock, so it refuses while an MCP server holds the writer. |
| `profile rotate-nonce-key <NAME>` | 32-byte HMAC | All outstanding nonces minted with the old key are invalidated. |
| `profile rotate-counterparty-key <NAME>` | 32-byte HMAC | Invalidates cached bindings. `counterparty refresh <domain>` rewrites one binding, and `counterparty warm-up` refreshes only the `HOME_DOMAIN` entries of the policy allowlist. Refuses with `counterparty.writer_locked` during a refresh and keeps the key. |
| `profile rotate-policy-state-key <NAME>` | 32-byte HMAC | Verifies the window-state store under the old key, then re-signs it under the new key, so accumulated `per_period_cap` / `rate_limit` history and unlisted and total-budget usage are preserved. A store that does not verify refuses the rotation. Integrity failures and missing authenticated network provenance have no recovery verb; create a profile under a new name. Before rotation, file I/O failures refuse without changing state; retry after access is restored. A running wallet process that holds the state's lock blocks the rotation, which then changes nothing; retry it. If a later step fails, the command exits `1` with `internal.unexpected_state`, and the message names the stored key. With "the old key is stored; retry the rotation", retry it. With "the new key is stored and verifies the state", no action is needed. With "the state may not verify", retry the rotation once: it changes nothing if the state does not verify. If it refuses, create a profile under a new name. A process that ends between the key write and the file write leaves a store that the stored key does not verify. No command recovers from that. Restore the old key entry from a backup of the keyring, or create a profile under a new name. |

```bash
stellar-agent profile rotate-attestation-key default
```
```json
{"ok":true,"data":{"profile":"default","rotated":true,"key_kind":"hmac_32_bytes"},"request_id":"..."}
```

## Retained smart-account charges

A bounded invocation charge closes when a later policy check or admission witnesses both profile endpoints above every authorization and envelope bound.

A refused admission still commits the closures its witness establishes.

Each queried window counts a closed charge through the later of its observation plus that window and its admitted accounting horizon.

A closed intent record remains until more than one week has passed since its observation.

Reset refuses while an intent remains open or retained. A closed and pruned intent does not block reset.

An open intent without an authenticated purpose permanently blocks reset for this profile. Continue with a new profile.

When an intent is open and the profile stores no `secondary_rpc_url`, the intent view reports that retained intents cannot close and asks for one.

When an intent is open and the stored endpoint configuration cannot load, the intent view reports that only stored endpoints that load close retained intents.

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
