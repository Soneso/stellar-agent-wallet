# Concepts: the security and governance model

See [Mainnet configurations and scope](getting-started.md#mainnet-configurations-and-scope)
for build configuration, admitted operations, and exclusions.

This document explains how the Stellar Agent Wallet lets an autonomous agent transact over MCP within the wallet's controls. It covers key custody, the policy engine, the operator-approval spine, the audit log, and smart-account authorization rules. It is conceptual; for command syntax see the [CLI reference](cli-reference/profile-and-governance.md), and for profile fields see [Profiles](profiles.md).

## The problem this model solves

An AI agent calls wallet tools on its own initiative. The model does not assume the agent is correct or honest. Instead, the wallet places fixed controls between every MCP tool call and any network or signing action:

- A **policy engine** evaluates each gated call to allow, deny, or require approval, before any signature. Reads the decision needs, such as the source account, can run first.
- Out-of-band **operator approval** is required for the cases the policy engine flags, and the approval is cryptographically bound to the exact transaction that will be signed.
- A **hash-chained audit log** records transaction submissions, signed
  authorizations, approvals, and explicit key-management and lifecycle events;
  see [The hash-chained audit log](#the-hash-chained-audit-log).
  MCP value-signing and commit/submit tools require the audit writer for every profile before signing-key access or submission.
  CLI value-moving signing verbs require it for persisted profiles.
  CLI `pay`, `claim`, and `accounts create` attempt keyed acquisition for synthesized profiles and tolerate an unavailable key or writer.
  A changed audit binding still refuses with `audit.log_binding_changed`.
  Synthesis applies when no profile is named and no `default.toml` exists.
- **Key custody** keeps signing seeds out of the reach of an agent that accesses the wallet over MCP. Seeds live in the platform keyring. Keyring signing loads a seed per signature into zeroize-on-drop buffers without memory locking. A CLI environment seed and its signing key stay in one zeroize-on-drop page, locked when the lock succeeds, until their wallet or signer drops them; Ledger seeds stay on the device.

A fifth control addresses a different risk: which tool definitions the agent may load. **Toolsets** package third-party or untrusted tool definitions and install only after publisher-signature and hash verification. The toolset's pin record is authenticated under an installation key in the platform keyring. A structural boundary keeps the dispatcher from routing a toolset to a signing tool it is not granted. A toolset narrows what the toolset dispatcher routes; it does not narrow the native tools the same server registers, and the caller chooses which toolset an invocation names. The four controls above bound native and routed calls alike. See [Toolsets](toolsets.md).

A sixth control stops an agent outright. The per-profile **emergency stop**, `stellar-agent profile halt`, refuses every action on the profile that signs or submits until the operator runs `stellar-agent profile resume`, with no server restart and no key or policy change. See [Emergency stop](#emergency-stop).

The default network is `stellar:testnet`. With no named profile and no `default.toml`, `stellar-agent-mcp` and commands such as `pay`, `claim`, and `accounts create` run on an in-memory zero-config testnet profile. Default builds enable the `mainnet-write` feature. Only a typed authorization issued for the action can satisfy the mainnet-write guard, and each binary attests its feature state. These builds admit only the scope-table operations, after setup and any consent the governing policy requires. Policy evaluation, sealed authorization, signing checks, and submission checks are separate boundaries. The endpoint determines the network, and each envelope signature must verify under it. Read-only commands retain mainnet selection and key-scope requirements.

## Two account models

The wallet operates against two different kinds of Stellar account, and each command belongs to one of them. Knowing which model a command uses tells you what you must have in place before it can run.

**Classic account operations** work with a keyring-held ed25519 key on its own. There is no contract to deploy: the source account is a standard Stellar account and the signing key is the account's secret. These commands are `pay`, `balances`, `trustline`, `claim`, `pool`, `mpp`, and `tx`. `fees` reads network fee statistics. `friendbot` provides unsigned faucet funding that changes on-chain account state, and `accounts create` creates a plain classic account. If you hold a funded classic key, you can run any of these directly.

**Smart-account operations** center on a deployed OpenZeppelin smart-account contract. Its context rules govern which signers may authorize actions, alongside signer sets, thresholds, and policy attachments. The keyring key signs as a delegated signer. See [Smart-account context rules](#smart-account-context-rules). `trade`, vault writes, and smart-account administration require an existing contract address. This includes `rules`, `signers`, `list-rules`, `migrate-verifier`, `timelock`, `execute`, and `multicall`. Eight smart-account verbs need no deployed smart account. `list-verifiers` reads the verifier allowlist and `list-intents` the verified window state; `register-multicall` and `unregister-multicall` edit the router registry. `deploy-webauthn-verifier`, `deploy-ed25519-verifier`, `deploy-spending-limit-policy`, and `deploy-policy` deploy infrastructure from a classic deployer key.

**Bootstrapping** bridges the two. `accounts deploy-c` is a classic operation:
the deployer signs with a secret key from an environment variable or with a
Ledger device, and the output is a new smart-account
contract address. Fund a classic key (`friendbot` on testnet), deploy the
contract (`accounts deploy-c`), then install rules and signers (`smart-account
rules`, `smart-account signers`). The agent can then trade or run vault writes
through the contract.

A handful of commands need neither model directly. `profile`, `credentials`, `approve`, `audit`, `toolsets`, and `counterparty` operate at the profile and operator layer. They configure the wallet, manage the approval spine and audit trail, or resolve counterparty metadata, independent of any single account.

### Prerequisite map

| Command group | Account model | What you need first |
|---|---|---|
| `pay`, `trustline`, `claim`, `pool` | Classic | A funded classic keyring key (`friendbot` funds one on testnet). |
| `balances`, `fees` | Classic | No signing key; both read public network state. With a profile, both can use its configured RPC provider credentials. |
| `mpp` | Classic | A testnet profile with an enrolled keyring signer for `mpp charge authorize`. The other `mpp` verbs record or reconcile the charge state the profile stores. |
| `tx` | Classic | No signing key. `tx status` reconciles a submitted transaction against the network, and `tx receipt clear` closes a submission record. |
| `friendbot` | Classic | The G-address to fund on testnet or Futurenet; no key. |
| `accounts create` | Classic | A new G-address, or `--generate`, which returns the new secret only in JSON output, also when a run fails after its request was sent. Friendbot mode needs no key. Profiles with mainnet protections refuse both. On standard testnet, sponsored mode signs with the sponsor key from `--secret-env` or `--sign-with-ledger`. On protected profiles, it signs with the enrolled keyring seed or `--sign-with-ledger`. |
| `accounts deploy-c` | Classic (bridge) | A funded classic deployer key; the command's output is the smart-account contract address. |
| `smart-account` (alias `sa`) | Smart-account | For `rules`, `signers`, `list-rules`, `migrate-verifier`, `timelock`, `execute`, `multicall`: a deployed OZ smart-account contract address (from `accounts deploy-c`), plus at least one signer or context rule installed for write verbs. `list-verifiers`, `list-intents`, `register-multicall`, `unregister-multicall`, `deploy-webauthn-verifier`, `deploy-ed25519-verifier`, `deploy-spending-limit-policy`, and `deploy-policy` need no deployed contract. |
| `trade`, `vault` (writes) | Smart-account | A smart-account contract address with a context rule authorizing the operation. |
| `profile`, `credentials`, `approve`, `audit`, `toolsets`, `counterparty` | Neither | An initialized profile; these operate at the profile/operator layer. |

## Key custody and the unlock window

Keys are never stored in configuration. A profile is a per-environment TOML file (schema version 2 for standard testnet and mainnet, or version 3 for protected testnet) that binds a CAIP-2 chain id, a protection level, an RPC endpoint, keyring entry references, thresholds, and the active policy engine. It holds no key material; each `*_key_id` field is a Keyring entry reference (a `service` + `account` pair) that names a platform-keyring secret. The signer seed, the nonce key, and every HMAC key live in the platform keyring (macOS Keychain, Linux Secret Service, Windows Credential Manager). An endpoint URL can embed a credential in its path or query on any network. Protected profiles refuse a username or password in the URL. The profile TOML is safe to back up only when no endpoint URL embeds a credential. The profile's `Debug` output additionally redacts `rpc_url`, `secondary_rpc_url`, and `oracle_provider_url`, since those may embed RPC credentials.

When a CLI command signs with a seed read from a `--*-secret-env` variable, the 32-byte signing seed is loaded into a short Unlock window. Keyring signers, the Ledger, and the MCP server never enter it; a keyring signer loads its key for each signature into a zeroize-on-drop buffer without a memory lock. The window works as follows:

- The wallet allocates a zeroed, isolated home, attempts the configured memory lock, then copies the borrowed seed and builds its signing key in it.
- The clock bounds wallet seed access and transfer to the unlock window. The default is 30 seconds; `wallet.unlock_ttl_seconds` accepts 1 to 600 seconds and refuses other values.
- When the lock succeeds, the seed and the signing key built from it stay in one locked, zeroize-on-drop page while their wallet or signer holds them. That page is not written to swap, but a hibernation image of the whole memory still holds it. Drop zeroizes the key and seed before unlocking and freeing, including on errors and panic unwind.
- The owner ceremony clears its parsing buffer before the signing operation runs. Copies that the strkey parser, signing library, and compiler make while a key is built or read or a signature is computed are not locked and are zeroized where those libraries allow. The wallet does not claim that no copy of a seed reaches swap.
- Testnet environment signers keep the seed for the command, which can outlast the TTL.
- An exported seed stays in the environment of the process and of every process the shell starts, for their whole life; copying and dropping it inside the wallet does not erase it. Runtime signing on protected profiles refuses environment seeds; mainnet signs with the enrolled seed in the keyring or with a Ledger that holds the enrolled key. On Linux the CLI marks itself non-dumpable before it starts any thread, so other processes of the same user cannot read its memory or environment or attach to it; the shell that exported the variable is not protected. On macOS and Windows the CLI sets no such flag.

The `mlock_required` posture in `[wallet]` controls what happens when pinning fails. The value `true` (default on Linux/macOS) fails closed and aborts the unlock; `"warn"` (default on Windows) proceeds with unprotected memory and emits a warning; `false` proceeds silently, with the operator accepting the swap-disclosure risk. The strings `"true"` and `"false"` act as `true` and `false`. The posture is set in the profile file and is not overlayable. No path logs the seed.

```toml
[wallet]
mlock_required = true       # default on Linux/macOS
unlock_ttl_seconds = 30     # default; must be in the range 1 to 600
```

## The policy engine

The active Policy engine evaluates each gated tool or command before it signs anything. Reads the decision needs, such as the source account state, can run first. Read-only CLI commands such as `balances` evaluate no policy. The engine returns one of three decisions:

- Allow: the call proceeds.
- Deny: the call is refused, carrying a typed reason.
- RequireApproval: the call is held pending an out-of-band operator approval.

Which engine runs is selected per profile in `[policy]`. `pay`, `claim`,
sponsored `accounts create`, `trade`, `vault`, `trustline`, and
`smart-account multicall` evaluate policy before signing. `pay` and `claim`
build or decode the envelope before evaluation. Sponsored `accounts create`
and `trustline` build the envelope before evaluation too, so the policy
arguments carry its fee. `trade` and `vault`
evaluate before their adapter submit paths construct transactions. Each of
these verbs except `smart-account multicall` uses the same value descriptor as
its MCP twin. `smart-account multicall` has no MCP twin; it evaluates the bundle
under the tool name `wallet_multicall` and requires the V1 engine.
`smart-account execute` submits an agent-key-signed `CallContract` invocation
under an on-chain context rule. It evaluates no rule decision and no default
deny. Under V1, it sizes the call as an unvalued contract call before signing,
under the tool name `stellar_smart_account_execute`. A matching rule with a
value criterion refuses the call with `policy.deny.unsizable_value_effect`
unless the rule sets `allow_opaque_signing = true`. Count limits charge the
call as one intent.
`pay` and `claim` gate their default
build-sign-submit flow and their `--build-only`, `--sign-only`, and
`--submit-only` invocations. The staged flows use the MCP commit path's decoder
and evaluate the decoded fields before signing or broadcasting.

An envelope that the decoder cannot classify into a sized shape follows the
opaque-signing posture. Under a matched value rule, it refuses with
`policy.deny.unsizable_value_effect` unless that rule sets
`allow_opaque_signing = true`. That setting never permits an envelope with a
contract call on `pay` or `claim`. `accounts create`'s Friendbot mode debits no
wallet-held funds and needs no policy gate.

`pay`, `claim`, and `accounts create` accept `--profile`. When neither
`--profile` nor `STELLAR_AGENT_PROFILE` names a profile and no `default.toml`
exists, they synthesize an in-memory testnet profile with the `Noop` engine.
A named profile with no file is refused. A mistyped name or stale environment
variable cannot replace a `v1` profile's policy gate with a permissive one.

### Noop engine

The Noop engine is the binding gate used when no full engine is configured. Its behavior is fixed:

| Profile | Tool | Result |
|---------|------|--------|
| standard testnet | any except `smart-account multicall` | Allow |
| standard testnet | `smart-account multicall` | refused with `policy.engine_required` |
| protected | non-destructive (`destructive_hint = false`) | Allow |
| protected | destructive | refused with `policy.engine_required` |

A protected profile is a mainnet profile, or a testnet profile with
`protections = "mainnet-equivalent"`. A destructive tool on a protected profile
cannot pass the Noop engine. `stellar_toolset_invoke` is a destructive tool, so
this engine refuses it even when its action only reads.
`smart-account multicall` requires the V1 engine. On standard testnet it refuses
a Noop profile with `policy.engine_required`. A protected profile refuses it
earlier: mainnet with `network.mainnet_write_forbidden`, protected testnet with
`profile.protected_writes_unavailable`. Newly minted profiles default to the V1 engine; profiles carried over from schema version 1 are set to Noop explicitly until the operator completes the key-rotation steps that stand up a V1 owner key. The engine choice governs policy evaluation. Mainnet writes also need sealed authorization, checked independently by signing and submission. On mainnet, `mpp charge authorize` and the four MPP write tools refuse with `network.mainnet_write_forbidden`. The MPP library function `commit_with_audit` refuses with the same code. Other `mpp` commands, the status tool and the other MPP library functions return `mpp.network_forbidden`.

### V1 engine

The V1 engine evaluates a signed policy document against typed Criteria. The document carries an ed25519 owner signature over its canonical form, produced with `profile sign-policy` and verified against the owner public key enrolled with `profile enroll-owner-key`; an invalid signature, or a signature from a key that was re-enrolled after signing, is rejected. The online agent holds only the owner public key. The seed stays with the operator and is supplied to `sign-policy` at sign time.

The signature covers every key the loader reads except the `[signature]` table itself. These are `version`, `scope`, and each rule's `match`, `criteria`, and `decision`, plus `reason`, `ttl_secs`, and `allow_opaque_signing` when the rule carries them. The signature also covers `contract_transfer_max_fee_stroops` and `[owner_rotation]` when the file carries them. A version 2 file adds `sequence`, and `engine` and `[protections]` or `[mainnet]` when present. Each level of the file accepts a closed set of keys, and each criterion kind has its own set. The loader refuses any other key before it checks the signature. The refusal names the key's location and the keys accepted there, never the key itself.
CLI `pay`, `claim`, `accounts create`, `vault`, `trade`, and `smart-account multicall` report a policy that fails its initial load as `policy.engine_unavailable`.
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

A version 2 policy accepts four more restrictions: an `unlisted` table on
`counterparty_allowlist`, `total_budget`, `balance_floor`, and `memo_binding`.
A version 1 policy that uses one fails to load. A policy without them keeps
its canonical bytes and its signature. The
[spending presets](profiles.md#generated-policy-body) that
`profile init` writes on mainnet use the first three.

The `unlisted` table decides a payment to a well-formed, verified recipient
outside the criterion's own list:

```toml
criteria = [
  { kind = "counterparty_allowlist", kinds = ["G_ACCOUNT"], allowlist = ["GA..."], unlisted = { mode = "budget", per_tx_stroops = 10_0000000, per_period_stroops = 50_0000000, window = "1d" } },
  { kind = "per_tx_cap", asset = "native", max_stroops = 500_0000000 },
]
```

`mode` is `deny`, `approval`, or `budget`, and an omitted mode denies.
`deny` keeps the `policy.deny.counterparty_denied` refusal unchanged.
`approval` requests approval at any amount, with the default approval lifetime
and a reason that names no address.
`budget` admits such payments without approval up to `per_tx_stroops` per call
and `per_period_stroops` per rolling `window`.
Under effective protected requirements, mainnet or mainnet-equivalent testnet,
a payment beyond either bound requests per-payment approval.
Standard testnet refuses excess with `policy.deny.unlisted_budget_exceeded`.
Approved spending counts in full against the budget. This policy requirement
grants no authority.
Each contributing debit must be nonnegative before summing, even when a mixed-sign
sum would be positive.
Every spelling of the budget asset, such as a classic asset and its asset
contract, counts in one budget.
`asset` sets the budget's asset and defaults to `native`. A debit in another
asset keeps the counterparty refusal.
`approval` and `budget` require `decision = "allow"`, and every other criterion
of the rule still applies.
`per_tx_stroops` must be below every `per_tx_cap` of the same asset in its rule.
`per_period_stroops` must be below every `per_period_cap` of the same asset and
window in its rule.
Both bounds must be below every `total_budget` of the same asset in its rule.
A rule carries at most one `unlisted` table.
Several rules may carry one, and every table must equal the policy's first in
mode, asset, both bounds, and window.
Equal budget tables share one counter per asset across the rules that carry
them. A rule without a table, its allow list, and its caps are unaffected.
The unlisted counter survives re-signing and restart. Its key contains the
asset and rolling window, with no signed-policy digest. Earlier classic-asset
rows and SAC rows count together without rewriting their stored spelling.
Address kinds are alternatives. G_ACCOUNT covers G and M; C_ACCOUNT covers C and W.
A destination is listed only when its kind is selected and its exact string or
base G or C appears in the list. An exact M or W entry covers only that mux id.
A G entry covers that G and every M on its key. An M entry leaves its G base
and every other mux id on that key unlisted.
Issuer and verified-domain checks also apply before the mode.
A missing destination or asset, an unverified home domain, a reserved kind,
or a gated-inflow failure refuses in every mode.
Other strkey forms and malformed strings return evaluation errors.
Raw arguments keep their denials in every mode.
The own-rule check of SEP-43 signing, undecodable staged pay or claim envelopes,
and exempted generic bundle inners refuse under an address criterion.
That check has no evaluated effects: no recipient class or amount exists for a
budget or approval threshold to bind. The SEP-43 transaction tools then decide
each decoded payment under its payment tool's rule, where these criteria
apply to the signed recipient and amount.

`total_budget` bounds the debits of one asset over the life of the signed
policy:

```toml
criteria = [{ kind = "total_budget", asset = "native", max_stroops = 200_0000000 }]
```

The allocation never renews with time. `total_budget` requires a version 2
policy; version 1 policies reject it. A policy with a different signed digest
starts a new allocation at zero. Every signing gives a version 2 body a new
`sequence`, so each signature starts a new allocation.
Every spelling of one asset, such as `native` and its asset contract, counts
against one allocation. The allocation persists across restarts, state
refreshes, clock changes, and owner resets. A signed, sent, or confirmed debit
stays counted through accounting expiry and operator clears.
A checked failure or non-inclusion releases that attempt's total-budget debit as `proved_unspent`; a failed transaction's fee remains charged in the native window.
An unclaimed authorization hold releases on invalidation or a committed expiry sweep; the original writer can cancel its reservation before exposure.
An x402 or MPP debit stays counted for the life of the signed policy.
Smart-account signing also charges total-budget legs under the pinned digest.
Only cancellation with the original unexposed proof releases its intent charge.
Replaying admission invalidates that proof, and binding prevents cancellation.
Witnessed invocation or schedule closure stops future use but proves no historical non-use.
Collection transfers the full charge into settled sums, preserving duplicate criterion debits.
Linked submission records carry receipt bookkeeping and never add another total charge.
A final charge is a debit no supported release changes: authorized x402 or MPP
spend, and a classic payment with a checked success. Once it is strictly older than one week and has no pending receipt update, a pruning write folds it into its policy, scope, and asset's settled sum. The sum
keeps the full amount through restarts, resets, and policy changes. A debit
whose outcome is unresolved stays an individual record. An exhausted allocation refuses with
`policy.deny.total_budget_exhausted`. Over MCP the message names the maximum
and the remaining amount; the CLI message reads `<verb> operation denied by
operator policy` and names no amount. The criterion requires `decision = "allow"`.
An exhausted allocation denies the payment and requests no approval. An
approval for a payment beyond an unlisted budget never lifts an allocation,
a cap, or a rate limit.
Period caps, total budgets, and unlisted budgets also refuse overflowing sums.
Exact-cap use remains allowed, including the largest representable amount.
Admission sum and count overflows return the governing period-cap or total-budget denial, except that an overflowing stored total-budget sum remains an invalid-state error.
An unlisted-budget overflow remains an accounting failure; its wire code depends on the surface below.
Durable accounting refuses unrepresentable time conversions and horizons, retaining the recorded exposure, even when a transaction has no bucket entries.
Durable accounting overflow uses these wire codes:

| Surface | Code |
|---|---|
| CLI policy-engine hydration and MCP policy-window read | `policy.accounting_overflow` |
| MCP x402 payment admission | `policy.accounting_overflow` |
| Submission recording and recorder hydration, CLI and MCP | `submission.record_unavailable` |
| Signed-intent recording | `submission.intent_record_unavailable` |
| MCP admission of SEP-43 effects, message signatures, SEP-24 sessions and Friendbot requests | `policy.engine_required` |
| MPP accounting, CLI and MCP | `mpp.state_unavailable` |
| State inspection | `policy.window_state_unverifiable` |

Diagnostics omit totals that cannot be represented exactly.
`profile enable-mainnet --check` reports each signed bound's committed use
and remaining amount in exact stroops, without changing wallet state. The
report is `null` when the use is unknown, and never zero for unknown history.
A confirmed `smart-account multicall` bundle counts each of its transfers
against the allocation and against an unlisted budget.
Under either criterion, a bundle with a call the wallet does not recognize as
a transfer refuses with `policy.deny.bundle_contains_generic_kind`.

`balance_floor` refuses a call that would leave the operating account's native
balance below an absolute floor:

```toml
criteria = [{ kind = "balance_floor", min_stroops = 2_0000000 }]
```

The check subtracts effective native reservations, the native debit, and the
account-paid fee from a live account read. A used authorization stays reserved
until release evidence covers that balance read. Native aliases and the current
network's native asset contract count alike. Debit and fee arithmetic is checked.
A result below `min_stroops` refuses with `account.floor_refused`.
A missing or future-dated read refuses with `account.unread`, and a read older than 120 seconds
refuses with `account.stale`. Any decision may carry the criterion.
Provisional evaluation skips the floor; the strict evaluation before signing
runs it. The criterion is enforceable only where a caller supplies an observed
read with its reservation sum. On testnet and mainnet, CLI `pay`, `claim`,
`trustline`, and sponsored `accounts create` supply both for a matched floor.
On standard testnet, `pay` and `claim` include build-only, sign-only, and submit-only
routes; the staged signing and submission routes use their commit tool's rule.
The MCP pay, claim, create-account, and trustline preparations and commits
also supply both. On standard testnet, a direct commit reads floor facts only for its own
rule; a floor only on the preparation rule adds no floor read.
Toolset payments also select the outer invocation rule for their shared floor read.
On testnet the early outer gate defers the floor, and the routed preparation and
envelope commit evaluate the outer rule strictly against that read.
Mainnet resolution binds both routed and outer first-rule floors to the locked mint.
The greater minimum applies under approval and policy authority.
On protected profiles, commits consider both rules, and signing resolution reads the
facts again before the mint. On protected profiles, both x402
tools also read the payer and its reservations, so a breach refuses with
`account.floor_refused`.
The SEP-43 transaction tools supply a plain account view for payment legs, and
a matched floor refuses there with `account.unread` too.

<a id="balance-floor-coverage"></a>

The store rechecks bound floor facts under the mint lock against its latest
authenticated reservations. It applies release evidence before requiring amounts.
An unreleased value or fee obligation with unknown amounts refuses floor use.
A zero Soroban debit also refuses without a linked non-native payment intent.
Listing and recovery remain available.

A passing floor needs authenticated coverage: the store accounts for every unreleased native-value or fee obligation.
The observed balance's ledger number and close time must reach the store's retained minimums; otherwise the check refuses with `account.unread`.
Where a witness confirmed the source account, the check uses the lower of the ledger numbers of both endpoints.
Retention and reset preserve unreleased obligations.
Reset releases expired or invalidated authorizations that were never claimed for signing or exposed, then removes eligible records while preserving coverage.
The first write of the store establishes coverage.
So does the balance read of a complete payment, claim, trustline or account creation, of an MCP preparation or commit, and of authorized signing, when a floor matches; that operation then refuses with `account.unread`.
Builds without a signature, sign-only and submit-only runs, and status queries do not establish it.
Establishing coverage sets the earliest admissible close time for later balance observations to at least 300 seconds after the store's current clock reading.
The first payment of a new profile can therefore refuse; the message then says that it can be repeated after 300 seconds.
It says so only when no higher retained minimum and no missing amount refuses too.
The repeated payment can still refuse because of too little balance or a change of the store in between.
Coverage belongs to one profile and does not know what another profile of the same account signs.
A transaction signed before the marker by a host whose clock later moves
backward lies outside that guarantee.
An unreleased legacy claim whose amounts cannot be established continues to
refuse floor use; use checked recovery or a new profile.
Re-signing and reset do not reconstruct missing exposure.

`memo_binding` requires the memo a destination expects, such as an exchange
deposit's customer memo:

```toml
criteria = [
  { kind = "memo_binding", bindings = [{ destination = "GA...", kind = "id", value = "123456" }] },
]
```

A criterion carries 1 to 64 bindings with distinct `G...` destinations.
`kind` is `text`, `id`, `hash`, `return`, or `any`.
`value` is required for every kind except `any`, which refuses it.
A text value holds at most 28 bytes; an id is a decimal without sign or
leading zero; a hash or return value is 64 lowercase hex digits.
A payment to a bound destination, or to a muxed address on it, needs a memo
of that kind and value.
Without one the call is refused with `policy.deny.memo_binding_mismatch`.
The MCP message names the required kind only. The CLI message names the verb
and says the operation is denied by operator policy.
Unbound and contract destinations pass.

CLI and MCP payment preparation evaluate the parsed memo. Signing and commit
evaluate the memo encoded in the envelope. Caller fields cannot replace that
signed fact, and the MCP commit still checks that its rebuilt envelope matches
the prepared bytes. An ID of zero is a present memo; IDs retain all 64 bits.
Text, ID, hash, and return memos remain distinct even when their values look
alike. An empty text memo in an existing envelope remains text, while an empty
text argument in payment preparation means no memo. Account creation prepares
with no memo. Creating an account at a bound destination is refused, since
creation carries no memo.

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
Single-shot tools refuse an escalation with `policy.approval_required_unsupported`, and multicall refuses it with `multicall.approval_required`.
The SEP-43 transaction tools carry the escalation of a single payment, path payment, account creation, or trustline change to a pending approval.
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
On standard testnet, a later endpoint identity refusal keeps the admitted spend.
On a protected profile both x402 tools check endpoint identity before minting the intent.
A sent submission keeps counting after an endpoint report alone, including a failure on chain or a refusal at the send.
Windowed value caps, unlisted budgets, and call limits account for submissions as follows:

<a id="accounting-horizons"></a>

- Timed exposure's horizon starts with the later of its recorded execution bound and first local success observation. Add the longest window duration from the original admission, the stored accounting bucket, or the current policy query; keep any later horizon already stored. Expiry checks each affected stored window; every horizon must pass before it removes exposure from all windows. A longer query can extend counting while exposure remains open. Equality still counts. Accounting expiry leaves `total_budget` charged.
- Unlinked untimed exposure has no accounting horizon. Checked recovery cannot prove its non-inclusion. Its window entries stay counted until checked recovery proves inclusion or an operator clears them with `tx receipt clear --acknowledge --acknowledge-unbounded`. After checked inclusion, confirmed debit or fee records age out of their recorded windows.
- Checked non-inclusion releases the attempt's exposed window records; checked failure releases payment value but retains the native fee and call count, dated at the checked ledger close time.
- Checked success retains the debit and call count as confirmed records, which age out of their recorded window.
- An operator override leaves timed exposure charged through its horizon; accounting expiry and operator clears never release `total_budget` debits.
- A reported ledger close time alone never backdates the horizon or releases spending.

Authorization holds follow the [ledger lifecycle](maintainers/security-internals.md#authorization-records-and-recovery) on either Stellar chain.
Signed smart-account intents close only after verified ledger observations show their execution deadline has passed.
A timelock schedule, which delays a contract call, also needs verified contract state showing it executed or was cancelled.
Closed intents count through the later of observed expiry plus the queried window and the horizon recorded at admission.
Equality and operator clear preserve that counting; total-budget charges remain after intent collection.
Intents without an authenticated purpose or execution deadline stay open and count indefinitely, including calls to `approve`, `increase_allowance` or `approve_for_all` in the host invocation or authorization tree.
Only cancellation with the original unexposed proof releases a signed intent's charge before exposure.
The classic envelopes the wallet builds on standard testnet carry no time bound. Their window charges count until an operator clears them with `tx receipt clear --acknowledge --acknowledge-unbounded`; `total_budget` stays charged after that clear.
Requirements-aware classic preparation gives protected testnet a zero minimum time and a deadline 120 seconds after the common clock's whole Unix seconds.
Protection preserves the actual testnet passphrase. Stored envelopes and explicitly presented deadlines keep their bounds.
Protected profiles refuse staged `pay` and `claim` modes, including `--build-only`, at entry.
Classic envelopes of protected profiles carry a deadline of at most 120 seconds, which bounds their horizon.
The authorization lifetime bounds when the wallet sends.
The envelope's on-chain deadline bounds when the chain can apply it.
The count is kept per profile and window, in the profile's window-state store.
Every `rate_limit` and `bundle_rate_limit` criterion of the profile with the
same window reads one shared count, whichever rule carries it.
Each criterion compares that shared count against its own `max_calls`.
A reservation that is still exposed also counts in the profile's other windows under the exposure rules above.
An open unlinked untimed reservation counts there until checked inclusion or its receipt clear.
A time-bounded one counts through the later of its own horizon and its accounting start plus that window's duration.
Signed-intent calls follow the [signed-intent accounting horizons](#accounting-horizons).
A timelock schedule also needs its terminal witness, and an intent without an authenticated purpose or execution bound counts indefinitely.
A confirmed call counts only in the window it was recorded under.
`bundle_rate_limit` counts each inner call of a multicall bundle.

Value criteria size a call through a typed value descriptor derived at the dispatch gate. A rule matching a value-moving tool constrains every debit leg, and per-asset caps aggregate across legs. A matched call whose value cannot be sized (including raw signing tools) denies fail-closed with `policy.deny.unsizable_value_effect` unless the rule sets `allow_opaque_signing = true`.

`minimum_reserve` requires the balance after the call's native debits and fee to stay at or above the required reserve plus margin. The required reserve is the account's reserve plus its selling liabilities from open offers, and one base reserve for each trustline the call opens, two for a liquidity pool share trustline. The account's reserve counts the entries it sponsors for others and leaves out its own entries that others sponsor. A trustline the account read shows as held opens none, so its removal or limit change adds nothing; one the read cannot show counts as opened. The trustline commands judge the asset the transaction carries, the resolved `CODE:ISSUER`, whatever spelling the caller used.

In a SEP-43 transaction, each operation sees the debits of the operations before it. The required reserve counts every entry whose reserve the wallet starts to pay, and each counts for every payment of the transaction, also for one that stands before it. A new trustline, a new data entry and a new offer count one base reserve each, and so does a signer or credit trustline the wallet sponsors for another account. A pool share trustline and an account the wallet sponsors count two, and a claimable balance one for each claimant. The active sponsor pays instead of the owner, so an entry another account sponsors adds nothing. A revoked sponsorship counts when its reserve passes to the wallet, for a claimable balance as ten. A removal frees nothing, because the account read does not show who sponsors an entry. For the same reason, a trustline that the transaction removes and opens again counts one. The wallet does not read data entries, so a change of an existing one counts one.

In a SEP-43 transaction, the `stellar_trustline_commit` rule judges each wallet-sourced pool share `ChangeTrust` as its own trustline operation, with or without other operations, and one with a limit of 0 opens nothing. Its leg carries no asset, so an `asset_allowlist` on that rule refuses it with `policy.deny.asset_not_allowlisted`.

Native aliases and the current network's native asset contract count alike as native debits. MCP pay/create-account/trustline/claim commits include envelope fees in `minimum_reserve`, as do CLI `pay`, `claim`, sponsored `accounts create`, and `trustline` for the envelope they select. A balance below that requirement refuses with `policy.deny.minimum_reserve_breached`; equality passes. MCP classic preparation selects the fee before the policy gate, so its `minimum_reserve` check counts `total_fee_stroops`. Its paired commit check uses the encoded envelope fee and can refuse preparation on mainnet.

Cap amounts are i128 and cross the wire as decimal strings.

In a multicall bundle, every call other than a typed transfer from the smart account has an unsizable value effect.

Each Deny carries a structured reason with a stable wire code. At the MCP boundary, account, strkey, and contract-id fields inside a deny reason are redacted to first-five-last-five characters before they cross the wire.

The tool registry is also fail-closed at startup: a duplicate tool registration, or an unrecognized policy-engine kind, is a fatal error rather than a silent fallback. This prevents a registration that mislabels a destructive tool as non-destructive from shadowing the real one and slipping past the mainnet gate.

## The approval spine

When the policy engine returns RequireApproval, the approval spine holds the action until the operator consents. The operator can run `approve --id <nonce> --profile <name>`, use the loopback inbox started by `approve serve`, or use the TLS-protected, passkey-authenticated inbox from `approve serve --remote`. The inbox lists pending entries, notifies the operator, and drives the same attestation path. An x402 payment is approved like every other payment; see [x402](mcp.md#x402). `approve list` shows pending entries in the terminal. The spine consists of a pending-approval store for each profile and a cryptographic attestation minted at approve time. All three approval surfaces write the consent row to the audit log, or queue it in the audit outbox, before the approval is persisted, and an approval whose row cannot be written does not take effect. Each inbox page carries a digest of the request it renders, and an approve from that page attests only that request. When the pending request changed after the page loaded, the approve is refused with `approval.presence_changed` and attests nothing, and a reload shows the current request. When an MCP server holds that profile's audit writer, all three surfaces queue their approval rows in the audit outbox, and the two inboxes also their rejection rows. The server appends a queued row to the log before any process loads a signing key for the approved action, unless the drain defers the batch; a protected consumption then refuses. Every surface refuses beside a process that does not drain the outbox, and on any other audit failure. An inbox rejection writes its row, then replaces the entry with a short-lived rejection marker, and the agent's commit returns `policy.approval_rejected`.

### The pending-approval store

The store is a per-profile TOML file holding a flat list of pending entries:

- A single exclusive advisory lock on a sidecar lock file is held for the store's lifetime. A second opener is rejected immediately.
- Writes are atomic (write-to-temp then rename, with a parent-directory fsync) and the file is created with owner-only permissions.
- Nonces are validated on load; malformed nonces are rejected. The cap counts 4,096 distinct nonces across all retained payloads and recovery bindings. Expired pending, attested and rejected payloads are pruned without evidence. Consumed tombstones require independent durable evidence even after expiry. The default entry TTL is 24 hours.

Entries are kinded. The kinds are `PaymentSimulated`, `TrustlineSimulated`,
`ClaimSimulated`, `SignWithPasskey`, `RegisterPasskey`, `ToolsetFirstInvokeGate`,
`TrustlineClawbackOptIn`, `RuleProposalSimulated`, `MppChargeSimulated`, `X402Payment`,
`Rejected`, and `Consumed`.

Trustline approvals name the holder, asset code, full issuer, and limit.
An absent limit means unlimited; zero means removal.
The MCP commit gate accepts only the approval kind of its tool.

Every process that shares an approval store must run a build that reads
`trustline_simulated` entries.
The trustline commit gate refuses a flat payment approval with
`policy.approval_required`; simulate and approve again to create a trustline
approval.

### What `approve` does

`stellar-agent approve --id <nonce> --profile <name>` loads the store and renders a wallet-controlled summary of the pending action. Canonical summaries render the stored intent. A canonical claim labels stored ledger-entry facts without another witness read at consent; execution compares those facts with the second endpoint before signing. Legacy payment, claim, or trustline summaries decode the envelope whose digest the attestation binds. A legacy entry whose stored digest differs from its envelope refuses with `approval.entry_inconsistent`. Every value renders control characters as visible escapes, so a hostile entry cannot inject terminal-rendering content into that summary. On standard testnet the operator confirms at the terminal, and the command then computes and records the attestation. On protected profiles consent needs a verified passkey assertion from an approval credential in the owner-signed policy. The operator approves on the local passkey page; both protected chains also support a signed approval origin. Recording is one-shot: a nonce that is expired, of the wrong kind, or already attested is rejected.

### The attestation

The attestation is an HMAC-SHA256 tag, keyed by the profile's attestation key (which lives only in the keyring), over a length-prefixed canonical input. The input binds the selected profile and chain along with the request:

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
A layout change bumps the tag; blobs under the previous tag do not verify.
Standard pending approvals use version 4 of this input, under the tag `stellar-agent-approval-attestation:v4`: the fields above, then the approval's kind, creation time, and expiry, then the approver, which is the local operator or the operator credential the remote-approval listener verified.
Standard testnet MCP commits require version 4; every other attestation version refuses, including protected consent retained after disabling protection.
Protected consent on either supported chain uses version 5 for an envelope, under the tag `stellar-agent-approval-attestation:v5`. It extends version 4 with a mainnet passkey approver naming the credential ID and the SHA-256 digest of the stored presence receipt.
Protected consent to a canonical intent digest uses version 6, under the tag `stellar-agent-approval-attestation:v6`, with the 32-byte intent digest in the subject slot.
The receipt holds a consent request ID, the random challenge input, the policy sequence, digest, and owner, the expected origin, the issue, expiry, and verification times, and the raw WebAuthn assertion.
The consent request ID names one ceremony; the approval nonce names the pending action.
The commit witness verifies the receipt again: it recomputes the challenge from the stored record and binding, checks the raw assertion under the credential key of the current signed policy, and requires that policy to be the one the receipt names.
A version 4 blob never verifies as version 5.
Signed-origin protected consent persists version 5 for an envelope and version 6 for a canonical intent digest, each with a version 2 presence receipt and the listener's verified policy identity.
User verification is the authenticator's signed statement that its configured verification ceremony succeeded.
The browser displays the transaction.
The authenticator need not display it.
Localhost ceremonies record signature counters without enforcing them.
Signed-origin login and decisions enforce counters once per assertion; equal nonzero or lower counts refuse, while zero may follow zero.
Receipt re-verification and commit do not update counters.
Mainnet consent runs on the localhost passkey page, which needs a display or `--open-by-operator`, or on the HTTPS listener of a signed approval origin; see [Mainnet configurations and scope](getting-started.md#mainnet-configurations-and-scope).

The length prefixes on the variable fields prevent boundary-collision attacks (two different nonce/uid pairs cannot collide into the same input). The `envelope_sha256` slot binds the attestation to the exact transaction envelope that will be signed. The `process_uid` (numeric OS uid on Unix) gives cross-account-on-host non-replay: a tag minted by one local user cannot be replayed by another.

For an ordinary approval, the MCP server recomputes the tag and compares it in constant time.
For a protected approval, it checks the proof against the durable record.
Switching to standard testnet cannot turn a protected approval into an ordinary one.
It reports an absent, malformed, unknown, expired, or mismatched approval with the single wire code `policy.approval_required`, so a caller cannot probe which of these states a nonce is in. Internal debug tracing keeps the distinction. A live rejection returns `policy.approval_rejected`. An approval held by a submission receipt returns `policy.approval_consumed`. So does a live consumed approval on standard testnet, or a proof of another operation on a protected profile. On a protected profile, a revoked approval returns `approval.revoked`, and a verified approval whose queued consent row has no exact Delivered evidence returns `approval.consent_undelivered`.

On standard testnet the attestation proves that **the keyring holder ran `approve`**, not that a human clicked "yes" in some agent-controlled UI. A protected attestation also binds a user-verified passkey assertion over the exact consent, so the HMAC key alone records no protected consent. The agent's own UI is not a trust input; the wallet-controlled `approve` step is.

What an attacker who can write to the store file can and cannot do: deleting a pending entry forces re-approval, which is a denial-of-service nuisance, not a bypass. The attacker cannot forge an attestation, because the HMAC key is in the keyring, not in the file. After the attestation key rotates, attestations minted under the old key fail verification. Unattested pending requests can still be approved under the new key.

### Agent-proposed context rules

`RuleProposalSimulated` uses the shared attestation with `proposal_sha256` in the digest slot.
`stellar_rule_create` resolves and stores every signer, policy, context, expiry, and `auth_rule_ids` in the pending proposal.
The commit gate verifies the operator's attestation and compares the stored chain with the binding.
The commit also compares that chain with the presented `args.chain_id`.
The digest covers the account, network, chain, full resolved definition, and summary line.
Every approval surface recomputes it and shows an inconsistent entry instead of the rule when it differs.
Approval refuses with `approval.entry_inconsistent`; the commit recomputes the digest and refuses `simulation.divergence` on a mismatch.
The CLI and both inboxes render consistent proposals in full, including account-wide authority and override warnings.

## First-invoke gate vs. per-action payment approval

Toolset-routed payments use two distinct controls, and only one of them is suppressible.

- The **first-invoke gate** fires the first time a toolset uses a signing-adjacent capability with no matching grant. On standard testnet it queues a one-time `ToolsetFirstInvokeGate` entry. On a protected profile it refuses a payment with `toolset.first_invoke_unavailable` and queues nothing. Once the operator approves an entry, a time-boxed toolset grant is persisted (default TTL 30 days) and matched on later invocations by the toolset, its installation, package version and digest, capability, destination, asset, and an amount range, plus its TTL.
- The grant suppresses **only** the first-invoke re-prompt. It does not stand in for payment approval.

A matching grant requires a version 3 HMAC that verifies under the profile's attestation key and profile/chain binding. It must be unexpired, with a lifetime of at most 30 days, and issued no later than the current time and at or after the second following the current installation. An invalid install time honors no grant. Consent issued in the install second re-prompts once. A forged or edited grant suppresses nothing.

The **per-action payment approval** (`PaymentSimulated`) is required when the routed payment or outer toolset policy requires consent. Both direct and toolset mainnet preparations bind the payment's stored intent; their commits rebuild the candidate from that intent. An existing envelope-only record retains consent to its exact envelope. A composed `Allow` uses a current first-invoke grant without another payment approval. See [Toolsets](toolsets.md) for how toolsets route payments.

A canonical commit uses the fresh source sequence and stored preparation fee,
then obtains one witness over the final bytes after clipping the deadline to
the original authority, execution and applicable grant ends. A direct canonical
commit needs no preparation nonce. A canonical toolset continuation authenticates
the original preparation envelope, nonce and expiry before minting authority
for the rebuilt bytes. A refusal before consumption leaves that nonce usable;
a later resolver refusal leaves it spent even if nothing is signed.

## The hash-chained audit log

Audit rows come from explicit event-writing operations. MCP balance reads
and payment simulations produce no automatic invocation row. Under V1, payment
simulations can reconcile overdue reservations and deliver owed accounting events.
Reconciliation acquires the audit writer, which can block audit-key rotation.
The event-writing paths include:

- Transaction submission and reconciliation: payment, account creation,
  claim, trustline, DEX, DeFindex, pool, and smart-account operations.
- Signing and payment protocols: SEP-43 transaction and auth-entry signing,
  x402 authorization, and MPP authorization, receipt, settlement, and state operations.
- Operator decisions: approvals and rejections, including remote consent.
- Key and lifecycle changes: signer/owner enrollment, HMAC-key rotation,
  state resets, profile halts and resumes, audit recovery, wallet mlock
  failures, and smart-account governance.

The operation's event and failure path determine when it writes. Some rows
gate transmission or authorization; post-confirmation row failures can be
reported after the chain action succeeds.
Older rows and replayed operations can hold error codes that the wallet no longer answers,
such as `network.mainnet_authorization_refused` for `network.protected_authorization_refused`.

The audit log is a per-profile, append-only JSONL file. Its writer is a
per-profile singleton holding an exclusive lock on a sidecar lock file.
It appends with an fsync per line and rejects a second writer.
Readers, including `audit verify`, tailing, and log shipping, remain unblocked.
Files rotate at a size bound with a fixed number of rotated files retained.

### What is recorded

Each entry carries a timestamp, the tool name, the chain id, the **argument key names** (`arg_keys`), the envelope hash, and the nonce id. It also carries the policy decision (`allow` / `{"deny": "<code>"}` / `require_approval`), an optional decision reason, a request id, the event kind, and the previous entry's hash. The event kind enumerates tool invocations alongside smart-account lifecycle events (rule changes, signer-set and threshold changes, passkey registration and assertion, multicall, timelock, channel-pool, rotation handoff, and others). Recorded submissions write `value_action_pending` with the gate-sized value legs before sending. No endpoint answer writes an outcome row. A primary-only success on mainnet or protected testnet leaves the receipt Pending without a final ledger; standard testnet records the reported success on the receipt. The pending audit row stands. `value_action_failed` closes the pending row of a submission refused before exposure and before any send. After exposure, refusal retains any recorded pending row, receipt, reservation and spent approval, or an owed consumption. Key-writing profile commands record `keyring_key_written`. `x402_payment_authorized` is written before a signed x402 authorization leaves the wallet in the RPC re-simulation, and records the signature expiration ledger through which that authorization is valid on chain. `x402_authorization_withheld` is written when that payment then fails, paired with the authorized row by its request id. Approval rows (`approval_attested`, `approval_rejected`, and their remote twins) are written before the decision takes effect.

Raw argument **values are never logged**: `arg_keys` holds only their key names. Typed event fields such as the value legs of `value_action_pending` retain each leg's amount, asset, and redacted destination. In a decision reason, a secret key becomes `[REDACTED]`, an account keeps its first and last five characters, and a transaction hash its first and last eight. The reason an operator gives `profile halt`, `profile reset-window-state`, `profile reset-mpp-state`, or `audit acknowledge-outbox-loss` is redacted the same way wherever it is recorded or shown. The envelope hash is left intact because it is a SHA-256 digest carrying no user data.

### Tamper evidence

Each entry's hash is the SHA-256 of its canonical JSON concatenated with the 32 raw bytes of the previous entry's hash. The canonical body sets `previous_entry_hash` to `""` and omits `entry_tag`. The first entry of the very first file chains off a fixed zero block; each later file chains off the prior file's rotation-handoff entry. Under keyed operation, each file also carries a `root_hmac` sidecar signing the chain root with the profile's audit key. Unkeyed writers write neither the sidecar nor entry tags.

A writer that holds the audit key also stores an `entry_tag` on every entry: an HMAC-SHA256 over the entry's hash under a key derived from the audit key. The tag sits outside the hashed body, so entry hashes match with or without it. The first keyed acquisition appends an `audit_entry_tags_started` row, and keyed writers refuse an unauthenticated tail past it. Every later entry must carry a valid tag, except where an `audit_entries_quarantined` row or an open-repair `audit_entry_tags_rekeyed` row covers prior entries with warnings.

`audit verify` walks the files oldest-first and checks each entry's `previous_entry_hash` against the recomputed prior-entry hash. It checks cross-file chain bridges and confirms that each rotated file ends on a rotation handoff that names that file's own archive basename, defeating file substitution. When an HMAC key is supplied, it verifies each non-empty file's chain-root sidecar and checks entry tags past the boundary row, subject to quarantine and open-repair rekey warnings. `audit verify --profile` reports the tag check as `entry_tags_verified` and `entry_tags_boundary`; without `--profile` no tag is checked. Verification failures use a closed set of wire codes (for example `audit.chain_broken`, `audit.rotation_gap`, `audit.hmac_mismatch`, `audit.entry_tag_invalid`), with line and file detail kept out of the code.

### Fail-closed on an unminted audit key

`profile init` creates the audit key. For a profile without one,
`stellar-agent profile rotate-audit-key <name>` creates it.
MCP value-signing and commit/submit tools require the audit writer for persisted and synthesized profiles before signing-key access or submission.
CLI value-moving signing verbs require it for persisted profiles.
An unavailable key or writer refuses
with `audit.chain_key_unavailable`, subject to the specific audit refusals
described in [Audit-log recovery](maintainers/audit-log-recovery.md).

The submission recorder writes the pending row before the send, and a confirmed submission it records writes no further value-action outcome row.
Read-only tools and simulate steps do not reach the signing preflight.
V1 MCP payment simulations can still acquire the writer for reservation
reconciliation and owed accounting events.

`pay`, `claim`, and `accounts create` synthesize a testnet profile when no
profile is named and no `default.toml` exists. It attempts keyed audit
acquisition and tolerates an unavailable key or writer. A changed audit
binding still refuses with `audit.log_binding_changed` before signing or submission.

The four sign-only tools (`stellar_sep43_sign_transaction`,
`stellar_sep43_sign_auth_entry`, `stellar_sep43_sign_message`, and
`stellar_sep53_sign_message`) run the same preflight. Each writes
`opaque_payload_signed` when it produces the signature,
recording the redacted payload digest and signer. The caller broadcasts externally.
A transaction or auth-entry signature also records the allowed payment legs
with amount, asset, and redacted destination. Empty legs are omitted, so
message signatures and signatures without a payment keep their serialized row
shape.

Both SEP-43 transaction tools decide each payment the transaction authorizes
under the rule of its payment tool, after the tool's own rule allows. They
charge the policy windows for that usage before the signer loads; a later
signer, signing, or send failure keeps the charge. Effects the wallet cannot
value need `allow_opaque_signing = true` on the tool's own rule. A wallet
payment to itself is a payment. A claimable balance counts only claimants
other than its source and the wallet. A wallet merge and a signer or
threshold change always refuse; another account's merge into the wallet has
no value effect. An operation of another account counts only when that
account's signer set, read at signing time, lists the wallet key. An
approval requirement of one payment, path payment,
account creation, or trustline change returns a pending approval, and the
repeat with its `approval_nonce` signs and spends it. See
[the MCP guide](./mcp.md#sep-43-transaction-effects).

The auth-entry tool decides each token transfer, allowance, and burn that the
signer's account authorizes in the preimage's invocation tree under the
`stellar_pay_commit` rule, with the contract asset, the exact quantity, and the
recipient. It charges those payments and its own count before the signer
loads. A call it cannot value needs `allow_opaque_signing = true`, and an
approval requirement refuses with `policy.approval_required_unsupported`. See
[the MCP guide](./mcp.md#sep-43-auth-entry-effects).

## Emergency stop

`stellar-agent profile halt <name> [--reason <text>]` stops a profile's agent
at once. It writes a halt marker, `profiles/<name>.halt` in the data directory,
holding the time of the halt and the redacted reason. While the marker exists, both
binaries refuse every action that signs or submits, and the MCP server refuses
every tool that is not read-only:

- The MCP server checks it at the start of every tool call that is not
  read-only, after applicable mainnet build refusal and before call-time keyring access, policy evaluation, store reload, or
  network request. A running server needs no restart: the next call refuses.
  Freshness checkpoints recheck halt before verification reads; a call past its last check can finish.
- Each CLI verb that signs or submits checks it after loading the profile and
  before reading a signer or sending a request. A verb that passed the check
  before the halt runs to completion.

After applicable structural, build, and CLI endpoint refusals, both refuse with `profile.halted`, naming the halt time, the reason, and the
resume command. A marker that exists but cannot be read refuses with
`profile.halt_unreadable`. On protected testnet, unsupported actions return
`profile.protected_writes_unavailable`. Staged `pay` and `claim` modes refuse
with that code before the endpoint flags and the halt check.

The halt stops new signatures, not the ones the wallet already handed out. A
SEP-43 sign-only signature, an x402 payment payload, or an MPP credential
returned before the halt stays valid, and whoever holds it can still broadcast
it.

The halt leaves the operator's tools working. Read-only tools and commands, the
profile resource, the key ceremonies (`profile sign-policy`, `profile enroll-*`,
`profile rotate-*`), and the approval surfaces stay usable, so the operator can
inspect the damage and replace keys before resuming. The CLI verbs that only
record or reconcile local state, `mpp receipt record`, `mpp settlement
reconcile`, `mpp state prune`, and `tx status`, also stay usable for the
operator. `stellar-agent profile resume <name>` removes the marker. Both commands write audit rows,
`profile_halted` and `profile_resumed`.

The marker carries no signature. Anyone who can write the data directory can
remove it, so the halt stops a misbehaving agent and does not defend against a
compromised host account. `mcp_disabled` in the profile file is the other
per-profile switch: it refuses the MCP server's start, while the halt also
covers a running server and the CLI.

## Smart-account context rules

Some agent accounts are on-chain OpenZeppelin smart accounts rather than plain key-pair accounts. Authorization for these is governed by Context rules.

- A **context rule** is identified by a `u32` rule id and governs which signers may authorize which actions.
- An **AuthorizationInfo** declares groups of signers, each with an M-of-N threshold, combined across groups by an AND/OR combinator (the quorum). Quorum semantics are fail-closed: an empty signer set is an error, not a no-auth transaction.
- The **auth digest** is `sha256(signature_payload || context_rule_ids_xdr)`. A smart-account signer signs this digest rather than the raw signature payload. Binding the rule ids into the signed value closes a downgrade attack in which a hostile transaction sponsor swaps in a weaker set of rules; the digest matches the on-chain check. The `context_rule_ids_xdr` portion must be produced by the canonical encoder, since a hand-assembled byte string yields a wrong digest that fails only on-chain at submission.
- A rule's **context type** scopes which invocations it can authorize: `Default` matches any invocation; `CallContract` scopes it to one target contract; `CreateContract` scopes it to deploying one specific WASM hash. A `CallContract` rule combined with an external Ed25519 signer and a spending-limit policy is the bounded-agent-delegation shape: see [Agent delegation](agent-delegation.md).

Passkey (WebAuthn) ceremonies use a browser handoff. Registration and signing entries live in the approval spine. Assertions are pre-verified off chain, including signature normalization, and registration and assertion are recorded as audit events. [Security internals](maintainers/security-internals.md) describes their approval-spine and attestation mechanics.

**Signer-set baseline.** Every signature authorized by a rule other than rule 0 compares the live signer set with the state in the profile's audit log. The comparison holds the rule's lock and reads both RPC endpoints, which must agree. Rule 0, the bootstrap rule, is exempt from the rule lock, the signer-set check, and the pin check.

Version 2 covers a signer added, removed, swapped in any byte of key data, or reassociated to another id. It covers a Delegated contract-address signer replaced, a simple-threshold value changed, and the simple-threshold policy attached or detached outside the wallet. Version 1 signer-set state keeps only the first 16 bytes of an `External` signer's key data. It cannot represent a contract delegate. `signers refresh` records version 2 state.

On a rule with a pin record, each live verifier is compared with the verifier pin, and each live policy with the policy pins. All 32 bytes of the live code hash must equal the pinned hash, so two executables that share a hash prefix are two different codes. An external reference must also match its pinned reference identity and full resolved hash. A pin record that holds only eight-byte hash prefixes cannot authenticate code: signing under the rule refuses with `sa.wasm_pin_incomplete` until the rule is reinstalled through an independently authorized rule such as rule 0. A rule with a live policy whose record pins no policy refuses with `sa.policy_pin_missing`. During a `migrate-verifier` pair, the migrating rule skips its verifier pin check. The attached policy set itself is not recorded. A policy attached outside the wallet whose full code hash and reference identity match a pin is not detected by pins. A rule without a pin record has no code check. That includes a rule whose created row the audit log refused, which the install reports as `sa.pin_record_write_failed`.

The comparison does not cover rule 0, weighted-policy weights and thresholds, spending-limit configuration, arbitrary policy storage, or rule scope and expiry. A weighted-threshold or spending-limit policy attached or detached outside the wallet is not covered, subject to the code check above. Shared administration or a shared stale view can defeat the comparison even when endpoint hosts differ. The host predicate is a naming convention; the operator's provider attestation carries responsibility for independence. Changes between observation and the ledger that settles the transaction are not covered. Re-simulation before submission does not prove equality at execution. See [signer-set lifecycle](cli-reference/smart-account.md#smart-account-signers--signer-set-lifecycle).

## MPP authorization is not settlement

The sponsored MPP lifecycle records three independent facts. `authorized` means
the wallet consumed value-policy budget, signed once, cleared re-simulation and
audit, and attempted one-shot credential delivery. `receipt_observed` means a
trusted host reported success; it is not ledger proof. Only reconciliation can
set the independent ledger outcome to `settled` or `failed` after verifying the
exact transaction and payer authorization through RPC. `failed` speaks about the
transaction that was named, not about the charge: the server can still settle the
charge with another transaction until the signature expires.

Missing delivery or receipt does not restore policy budget and does not permit a
fallback signature. `authorized_withheld` and `indeterminate` are no-retry
states. See [Agent payments with MPP](agent-payments.md).

## Glossary

| Term | Meaning |
|------|---------|
| Profile | Per-environment TOML config (schema version 2, or version 3 for a protected testnet profile) binding a CAIP-2 chain, protection level, RPC endpoint, keyring entry references, thresholds, and the active policy engine. Holds no keys; an endpoint URL can still embed a credential. |
| CAIP-2 chain id | `stellar:testnet` or `stellar:mainnet`; drives passphrase resolution and the mainnet-write gate. |
| Keyring entry reference | A `service` + `account` pair naming a platform-keyring secret; never the secret itself. |
| Unlock window | The clock-checked period when a wallet permits seed access or transfer. Seed residency lasts until its wallet or signer drops. See [Key custody and the unlock window](#key-custody-and-the-unlock-window). |
| Policy engine | Evaluates each tool/command to Allow, Deny, or RequireApproval. Noop and V1 are the two engines. |
| Criterion | One typed check inside a rule of a version 1 or version 2 policy that the V1 engine evaluates, such as a cap, rate limit, allowlist, or minimum-reserve guard. The `unlisted` table, `total_budget`, `balance_floor`, and `memo_binding` require version 2. Quorum and session-active criteria refuse in shipped dispatch paths because their required views are absent. |
| Approval spine | The storage and cryptographic substrate recording out-of-band operator approvals: a per-profile pending-approval store plus an HMAC attestation minted at approve time. |
| Attestation | An HMAC-SHA256 tag, keyed by the profile attestation key, over a length-prefixed input. It binds the profile name, chain id, approval nonce, subject digest, process uid, approval kind, lifetime, and approver. A protected attestation also binds a passkey presence receipt. On standard testnet it proves the keyring holder ran `approve`. See [The attestation](#the-attestation). |
| Audit log | A per-profile append-only hash-chained JSONL record of transaction submissions, signed authorizations, approvals, and explicit key-management and lifecycle events; raw argument values are never logged, while typed value legs keep amounts and assets. Verified with `audit verify`. |
| Context rule | An on-chain OpenZeppelin smart-account authorization rule, identified by a `u32` rule id; governs which signers may authorize which actions. |
| Auth digest | `sha256(signature_payload || context_rule_ids_xdr)`; the value a smart-account signer signs, binding the rule ids to close a downgrade attack. |
| External Ed25519 signer | A context-rule signer authenticated by a raw ed25519 key through a deployed verifier contract. The recommended signer shape for an autonomous agent's own key: see [Agent delegation](agent-delegation.md). |
| Spending-limit policy | A context-rule policy enforcing a rolling-window cap on SEP-41 `transfer` amount, evaluated during authorization on a `CallContract`-scoped rule. |
| Threshold policy | A context-rule policy requiring at least `N` of the rule's signers to authorize, evaluated by signer COUNT regardless of which specific signers are present. |
| Weighted-threshold policy | A context-rule policy assigning each signer an independent weight and requiring the sum of the WEIGHTS of the signers present in an authorization to meet a configured threshold. Retuned via `smart-account signers set-weighted-threshold` / `set-signer-weight`: see [Agent delegation](agent-delegation.md#weighted-quorums-for-multiple-agents). |
| Halt marker | The file `profiles/<name>.halt` that `profile halt` writes and `profile resume` removes. After applicable structural, build, and CLI endpoint refusals, every action that signs or submits, and every MCP tool that is not read-only, refuses with `profile.halted`; the CLI verbs that only record or reconcile local state stay usable. `stellar_toolset_invoke` applies the check to the tool its action routes to, so a read-only routed action answers. See [Emergency stop](#emergency-stop). |
| First-invoke gate | A one-time gate on a toolset's first use of a signing-adjacent capability; once approved, a time-boxed grant suppresses only that re-prompt. |
| Per-action payment approval | Policy-required consent bound to the actual executed payment envelope. |

## Retained smart-account charges

A bounded invocation charge closes when a later policy check or admission witnesses both profile endpoints above every authorization and envelope bound.

Each queried window counts a closed charge through the later of its observation plus that window and its admitted accounting horizon.

A closed intent record remains until more than one week has passed since its observation.

A schedule charge closes when both endpoints, above every authorization expiration, report its operation done or unset.

Intents without an authenticated purpose remain open. Calls whose authorization tree names `approve`, `increase_allowance`, or `approve_for_all` retain their charges without closure by authorization expiry.

Reset refuses while an intent remains open or retained. A closed and pruned intent does not block reset.

An open intent without an authenticated purpose permanently blocks reset for this profile. Continue with a new profile.

When an intent is open and the profile stores no `secondary_rpc_url`, the intent view reports that retained intents cannot close and asks for one.

When an intent is open and the stored endpoint configuration cannot load, the intent view reports that only stored endpoints that load close retained intents.
