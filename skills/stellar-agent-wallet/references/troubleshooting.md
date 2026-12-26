# Troubleshooting (wire and error codes)

Errors, guidance, logs, MCP stderr and CLI output never repeat a rejected value. Diagnostics name the argument, field, position or check and the accepted form. The rule covers policy semantics, policy keys outside the schema, credential registries and names, URLs, configuration values, profile names that resolve to no profile and CLI usage errors. File syntax errors report line and column.


See [Mainnet configurations and scope](https://github.com/Soneso/stellar-agent-wallet/blob/main/docs/getting-started.md#mainnet-configurations-and-scope)
for build configuration, admitted operations, and exclusions.

Reference for the stable wire and error codes the Stellar Agent Wallet returns,
and the action an agent should take for each. The wallet places fixed controls
between every tool call and any network or signing action: a policy engine, an
out-of-band operator-approval step, single-use nonces, and a tamper-evident
audit log. Error codes are typed and stable; recover by code, not by message
text.

## The result envelope

Tool and command results use a uniform envelope:

```json
{ "ok": true,  "data": { /* result */ }, "request_id": "..." }
{ "ok": false, "error": { "code": "policy.deny.per_tx_cap_exceeded", "...": "..." }, "request_id": "..." }
```

- `ok` is `true` on success, `false` on any failure.
- `data` is present only when `ok` is `true`; `error` only when `ok` is `false`.
- `error.code` is the stable wire code. Branch on it.
- `request_id` correlates the call with the audit log. Quote it when asking the
  operator to investigate.
- Five MCP tools return a bare success payload: `stellar_toolset_list` returns a
  JSON array, and `stellar_dex_trade`, `stellar_dex_quote`,
  `stellar_defindex_vault_deposit`, and `stellar_defindex_vault_withdraw` return
  an object carrying `status`. Their business errors use the envelope.
- Arguments that do not match the tool's input schema return a tool result with
  `isError: true`. For a missing field or a field of the wrong type, the text is
  `<tool>: the arguments have a missing field or a field of the wrong type or value`.
  An unknown argument name refuses before that check, with the text
  `<tool>: unknown field "<name>"; allowed fields: <names>` or
  `<tool>: unknown field "<name>"; takes no fields`. In the `args` of a toolset
  call it refuses the same way, and `<tool>` is the routed tool.
- Some refusals use the JSON-RPC error channel instead of the envelope.
  Arguments that match the schema but fail a value check, and a `chain_id`
  mismatch, return JSON-RPC error -32602. The toolset capability refusals are
  JSON-RPC errors too.
  `toolset.first_invoke_approval_required` is a JSON-RPC error too, and its error
  data carries the `approval_nonce`.
- By default every CLI command prints exactly one envelope on stdout and exits
  `0` on success, `1` on an error. Three `profile` commands add codes:
  `profile policy-check` exits `3` or `65`, `profile apply-fragment` exits `65`
  on a refusal, and `profile enable-mainnet --state` exits `3` when the
  enablement is absent. An argument the parser refuses (an unknown flag,
  a missing required flag, a malformed value) returns `validation.usage_error`.
  The message names the error class and the schema-defined argument, never the
  rejected text or the parser's own diagnostic; correct the invocation and
  retry. The lookup checks reported arguments against the top-level command
  schema and every subcommand schema. An unknown flag is named if another
  command defines it. Only when no reported argument matches any schema does
  the message use the fixed text
  `command-line arguments are not valid; run the command with --help for the accepted arguments`,
  which names no argument. Every refusal the argument parser reports ends with
  `run the command with --help for the accepted arguments`. `--help` and
  `--version` print text, not an envelope.

At the MCP boundary, account, strkey, and contract-id fields inside an error are
redacted to first-five-last-five characters, and transaction hashes to
first-eight-last-eight. The wallet never logs raw argument values, only argument
key names. Typed value events retain each leg's amount, asset, and redacted destination.

## Argument-format reminders (prevent most input errors)

- `chain_id` is the CAIP-2 id, `stellar:testnet` (default) or `stellar:mainnet`.
  Most MCP tools require it and it must match the active profile. The
  exceptions follow.
  - `stellar_x402_parse_receipt` and `stellar_toolset_list` take no `chain_id`.
  - `stellar_approval_status` and `stellar_signed_intents_list` take no
    `chain_id` and reject it as an unknown field.
  - The five `stellar_mpp_*` tools reject it as an unknown field and act on the
    profile chain.
  - `stellar_toolset_invoke` accepts an optional `chain_id` and forwards it to
    the routed tool.
  - `stellar_sep43_get_address` and `stellar_sep43_get_network` treat it as
    optional. They default to the profile chain and still validate a supplied
    value.
- Classic `amount` fields are decimal strings with an explicit unit, e.g.
  `"10 XLM"`, `"10.5 USDC"`. `stellar_pay` and `stellar_pay_commit` accept
  `amount_in_stroops`, a raw stroop integer string, in place of `amount`. DeFi
  quantity fields are raw base-unit integer strings. Never a JSON number.
- Asset is `"native"` / `"XLM"` for the native asset, or `"CODE:GISSUER"` for an
  issued asset.

## Payment argument codes

`stellar_pay`, `stellar_pay_commit`, and `stellar-agent pay` refuse a malformed
amount, asset, or memo before building the transaction.

| Code | Meaning | Agent action |
|---|---|---|
| `validation.amount_units_required` | The amount has no unit label, such as `"10"`. | Resend it with its unit, such as `"10 XLM"`, or pass `amount_in_stroops` to `stellar_pay` or `stellar_pay_commit`. |
| `validation.amount_precision_exceeded` | The amount has more than seven decimal places. | Round it to seven decimal places and resend. |
| `validation.amount_out_of_range` | The value exceeds 9223372036854775807 stroops (922337203685.4775807 in asset units) in magnitude, or an XLM amount and the fee together exceed it. | Resend an amount that stays within that limit, with the fee included for XLM. |
| `validation.amount_malformed` | The value is not a decimal number followed by its unit, or the unit is not the asset's code (case-sensitive for an issued asset, case-insensitive `XLM` for native). A payment of zero or less and a fee below 100 stroops per operation also refuse with this code, and the message names the minimum. A negative `amount_in_stroops` keeps the error of its parser. For the fee, `stellar-agent trustline` answers `trustline.fee_resolution_failed` instead, `stellar_trustline` answers as `stellar_pay` does, and `smart-account multicall --fee` has no minimum. `stellar-agent pay` and `stellar-agent accounts create` report every refusal to parse an amount under this code. | Resend the amount as a decimal string followed by the asset code, such as `"10.5 USDC"`. On the CLI, also check the precision and the range. For a fee, pass at least 100 stroops, or ask the operator to raise the profile's `classic_fee_per_op_stroops`. |
| `validation.starting_balance_below_reserve` | `stellar-agent accounts create --sponsor` or `stellar_create_account` got a starting balance below two base reserves (1 XLM), zero and negative amounts included. The network creates no account below that. Nothing was requested or signed. | Pass a starting balance of at least `"1 XLM"`, or more if the account must spend. |
| `validation.asset_invalid` | The descriptor is neither `native` or `XLM` nor `CODE:ISSUER` with a 1 to 12 character alphanumeric code and a valid G-strkey issuer. | Fix the descriptor and resend. |
| `validation.memo_invalid_type` | A hash or return memo is not exactly 64 hex characters, or, on `stellar-agent pay`, a text memo is longer than 28 bytes. The MCP tools refuse a longer text memo as an invalid argument before this check. | Resend a 64-character hex value for a hash or return memo, or shorten the text memo to 28 bytes. |
| `validation.memo_mutually_exclusive` | More than one memo field is set. The CLI parser refuses two memo flags as `validation.usage_error`. | Send one memo field only. |
| `validation.contract_payment_unavailable` | The destination is a W muxed contract address. Message: "Payments to a W muxed contract address are not supported. Pay the C contract address." It refuses before any account read, approval, nonce, signing or request. On mainnet the mainnet mode, feature and admission refusals come first. | Use the C address instead of the W address. |
| `validation.contract_payment_memo_unsupported` | A C or W destination carries a text, id, hash, or return memo, or a contract transfer envelope carries a memo. Message: "The network rejects a memo on a contract invocation. Remove the memo." On mainnet the mainnet refusals come first. | Remove the memo. |
| `validation.contract_payment_invalid` | An envelope holds a contract call that is not exactly one transfer of the asset argument to a C address, a claim envelope holds any contract call, or the asset argument is invalid. CLI `--sign-only` and `--submit-only`, MCP and toolset commit, the paired commit evaluation and the protected resolver return it. Message: "The contract call or its inputs are invalid. A payment accepts one transfer of the named asset to a C address, and signing needs an unsigned envelope. A claim accepts no contract call. Prepare the operation again." On mainnet the mainnet refusals come first. | For a payment, prepare it again and sign the unsigned envelope. For a claim, prepare the claim again; its envelope holds no contract call. |
| `validation.asset_contract_not_deployed` | The endpoint returned no live instance of the asset's contract, and the simulation failed. The contract may never have been deployed, or it may not be restorable. Nothing is sent. | Check the asset code and issuer. The payment does not deploy the contract; report it to the operator. |
| `validation.contract_payment_simulation_invalid` | The simulation failed, or its answer is not one successful transfer with the expected authorization. Nothing is sent. | Prepare the payment again. If it persists, report it to the operator. |
| `validation.contract_payment_footprint` | The transaction names a ledger entry the transfer does not need, names one twice, or has an invalid restoration index. Nothing is sent. | Prepare the payment again. If it persists, report the endpoint to the operator. |
| `validation.contract_payment_archived_entry` | The transaction restores an archived ledger entry other than the asset's contract instance or the recipient's balance. Nothing is sent. | Prepare the payment again. If it persists, report it to the operator. |
| `validation.contract_payment_witness_unavailable` | On a protected profile, the evidence of the second endpoint is missing, or it lacks the source account or the simulation of the transfer. Nothing is sent. | Retry the payment. If it persists, report it to the operator, who checks `oracle_provider_url`. |

The two MCP payment tools return the four amount codes as a JSON-RPC
invalid-params error whose message starts with the code, and
`validation.asset_invalid` as one whose message starts with `invalid asset:`
followed by the code. `stellar_pay` returns the two memo codes in the result
envelope; `stellar_pay_commit` reports either of them as `nonce.expired`.

## Business-id codes

Every value call on a protected profile names its operation with a business id: the MCP
`business_id` argument and the CLI `--business-id` flag.

| Code | Meaning | Agent action |
|---|---|---|
| `validation.business_id_required` | A value call on a protected profile has no business id. | Resend with an id that names this operation, such as an invoice number. Keep it for every retry of the same operation. |
| `validation.business_id_invalid` | The id is longer than 64 bytes or holds a character outside printable ASCII, a space included. | Resend with 1 to 64 printable ASCII characters and no space. |
| `operation.business_id_conflict` | The id names another intent, or the operation does not bind the envelope. A resumed canonical toolset payment first refuses a matching live consumed preparation with `nonce.replayed`. Nothing signs or sends. | A compacted payment may already have paid even if its terms can no longer be compared. Ask `stellar_transaction_status` for the original `business_id` before using a new one. Retry the earlier operation only with its original arguments. |
| `operation.business_id_mismatch` | A commit names an id other than its preparation's. Nothing signs or sends. | Commit with the id the preparation used. |
| `operation.capacity` | The profile's operation store holds no room for a new record. | Finish or reconcile waiting operations, then retry. |

Older audit rows and replayed operations can hold error codes that the wallet no longer answers,
such as `network.mainnet_authorization_refused` for `network.protected_authorization_refused`.

A matching retry under a retained id succeeds with `status: "replayed"` and the stored
`operation` instead of new work. Follow its `next`. `none` means the
operation ended, and `wait` means it is in flight or of unknown outcome:
reconcile with `stellar_transaction_status` or `stellar-agent tx status`.
For mainnet and protected testnet exposures, a status read without a checked
decision leaves a `pending` receipt unchanged until its accounting horizon.
Then the receipt becomes `ambiguous` with `submission.accounting_expired`,
and the chain outcome stays unknown. Only checked
recovery with matching evidence from the primary and oracle settles it,
and recovery runs only while the profile is protected.
`approve` means it awaits approval, and `retry` means a further attempt may
run.

| Code | Meaning | What to do |
|---|---|---|
| `recovery.retry_refused` | The operation is `not_included`, but the checked decision of its last attempt is not yet projected onto that attempt's receipt. Nothing signs or sends. | Do not resend under a new id. Wait for the projection, or ask the operator. |

## Policy-engine codes

The policy engine evaluates every gated call before any signing, returning
Allow, Deny, or RequireApproval. Reads the decision needs, such as the source
account, can run first. On standard testnet, the Noop engine allows every
action except `smart-account multicall`. On a protected profile, it allows
non-destructive tools only. It refuses the rest with `policy.engine_required`. The V1
engine is first-match, default-deny over signed, typed criteria.

| Code | Meaning | Agent action |
|---|---|---|
| `policy.deny.<reason>` | A V1 criterion denied the call (`<reason>` is the typed reason: `per_tx_cap_exceeded`, `per_period_cap_exceeded`, `rate_limit_exceeded`, `counterparty_denied`, `minimum_reserve_breached`, `no_matching_rule`). MCP carries the redacted reason. The classic CLI verbs retain the code and render `<verb> operation denied by operator policy`. | Do not retry as-is; the policy forbids this operation. Report the reason to the operator. Only the operator can change policy. |
| `policy.deny.unsizable_value_effect` | A value rule matched a tool whose value cannot be sized, including the raw signing tools. For a SEP-43 transaction tool it also means: the transaction holds an offer, pool deposit, sponsorship, wallet clawback or unvalued contract call without the tool rule's opt-in; or it merges an account or changes a signer, master weight or threshold, which always refuses. | Size the call through a supported verb, or ask the operator to set `allow_opaque_signing = true` on the matched rule if raw signing is intended. A merge or authority change cannot be signed through these tools. |
| `sep43.invalid_xdr` (SEP-43 transaction tools) | The envelope is malformed or legacy V0, it already holds 20 signatures, an operation amount is negative, the resource fee exceeds the transaction fee, a payment, claimable balance or trustline that the policy decides has a malformed asset code, a trustline is on XLM, or a valued transaction has a text memo that is not UTF-8. A wallet-sourced pool share `ChangeTrust` makes a transaction valued, as a credit `ChangeTrust` does. The message names the operation index, kind and field for a negative amount. | Rebuild the transaction. Not retryable with the same bytes. |
| `policy.deny.unlisted_budget_exceeded` | A payment to an unlisted recipient exceeds the `unlisted` budget's per-payment or per-period bound; over MCP the message names the bound, its maximum, and the attempted amount, and the CLI message names no amount. Standard requirements refuse excess. Protected requirements request per-payment approval with `policy.approval_required`. | Do not retry unchanged. A smaller payment fits the per-payment bound; the period bound frees as earlier unlisted payments leave the window. Listing the recipient is an operator policy change. |
| `policy.deny.total_budget_exhausted` | The payment would exceed a `total_budget` allocation, which never renews; over MCP the message names the maximum and the remaining amount, and the CLI message names no amount. | Do not retry unchanged; time never renews the allocation. Unclaimed authorization holds release on invalidation or a committed expiry sweep; checked failure or non-inclusion can release an attempt's debit. Only the operator can sign a new policy, which starts a new allocation. |
| `policy.total_epoch_stale` | A total-budget debit was sized under a policy other than the pinned one. | Prepare the payment again. |
| `policy.total_epoch_unavailable` | Total-budget accounting cannot read the policy pin. | Report it to the operator. |
| `policy.total_epoch_retired` | The pinned policy admits no further total-budget debit from the spending window it loaded. | Report it to the operator, who signs and installs a new policy. |
| `policy.deny.memo_binding_mismatch` | A bound destination needs the configured memo kind and exact value. MCP names the required kind; the CLI message identifies the verb and policy denial. | Re-prepare with the exact memo the destination requires. Do not guess a value. |
| `account.unread` | A `balance_floor` lacks a usable observed balance or complete native-exposure facts: no read, a future read, deficient release coverage, an unquantifiable retained obligation, or retained history that cannot prove complete exposure. A protected MCP commit also refuses when the preparation tool's rule carries a floor and the commit tool's rule carries none, or a lower one. | A failed account read before the gate returns its own network code. The authorization resolver maps a failed readiness or account read to `network.protected_authorization_refused`. On a protected profile, an `account.unread` refusal after preparation can come from unequal floors: put the same floor on both tool names. On standard testnet, a direct commit selects floors from its own rule. A toolset payment also selects its outer invocation rule; on standard testnet, the routed preparation and envelope commit evaluate that rule's floor strictly against the same read. When the message ends with "the operation can be repeated after 300 seconds", repeat it then. The window store, such as that of a new profile, got its native coverage marker at this refusal or less than 300 seconds before. The repeated operation can still refuse for too little balance or a change of the store in between. Without that ending, a `--build-only`, `--sign-only` or `--submit-only` run may have met a store without the marker, which such a run does not set; a complete operation sets it. Otherwise do not retry; report it to the operator: re-signing or resetting cannot reconstruct lost history. |
| `account.stale` | The floor's account read is older than 120,000 ms. | Repeat the operation, which reads the account again. |
| `policy.accounting_invalid` | An accounting contributor is negative, or the durable store receives a malformed native debit or fee. | Do not retry unchanged. Re-prepare from authenticated action facts; for stored history, ask the operator to inspect the record through the existing recovery commands. Re-signing does not repair invalid history. |
| `policy.accounting_overflow` | A checked accounting amount, count, native aggregate, time conversion, or horizon exceeds its range. | Do not retry unchanged. |
| `account.floor_refused` | The payment would leave the native balance, after reservations, debit, and fee, below the floor. | Do not retry unchanged; pay less or ask the operator to fund the account. |
| `trustline.clawback_opt_in_required` | Trusting a clawback-enabled issuer requires a recorded operator opt-in; removing the line does not. On mainnet the CLI also returns it when no valid opt-in is left after the confirmation; it signs nothing and prints no nonce. | Ask the operator to run the printed `stellar-agent approve --id <nonce> --profile <name>` opt-in, then re-invoke. Without a printed nonce, re-invoke first to request one. |
| `policy.approval_required` | A two-phase signing verb reached its commit step without a recorded, valid and unexpired operator approval. This code covers missing, expired, wrong-kind, hash mismatch, and HMAC mismatch approvals, so callers cannot probe which. Live rejected and consumed approvals use `policy.approval_rejected` and `policy.approval_consumed`. On testnet, CLI `pay`, `claim`, sponsored `accounts create`, and `trustline` also return it for an approval decision, with a message that points to MCP. | Ask the operator to run `stellar-agent approve --id <nonce> --profile <name>`, then repeat the call with `approval_nonce`. Use the approval nonce from simulation, which checks both tool names. If the request expires or no request exists, simulate again and review the new response. |
| `policy.approval_required_unsupported` | The policy requires approval for a tool without an approval flow: the SEP-43 auth-entry and message verbs, SEP-53 `sign_message`, `stellar_sep24_interactive_url`, or a DeFi tool (`stellar_dex_trade`, `stellar_defindex_vault_deposit`, `stellar_defindex_vault_withdraw`). For the auth-entry verb this includes a `stellar_pay_commit` approval requirement on one of its token transfers. The SEP-43 transaction tools refuse with it for a transaction that is not one payment, path payment, account creation or trustline change. A standard testnet x402 address mismatch without proof under RequireApproval also uses this refusal. The wallet refuses fail-closed rather than act without approval. | Cannot proceed via the agent. Ask the operator to either adjust policy so this operation does not require approval, or perform it through a two-phase tool (`stellar_pay`, `stellar_create_account`, `stellar_trustline`, `stellar_claim`, `stellar_rule_create` and their `*_commit`). `stellar_sep24_interactive_url` has no two-phase tool and works only on standard testnet. There it needs an `allow` rule before a last rule that requires approval for every tool, because the first match wins. On mainnet, Allow without proof pays in one call. RequireApproval without proof queues. After owner approval, repeat with both approval arguments. The operator approves with `stellar-agent approve --id <nonce> --profile <name>`. Standard testnet x402 approvals use the terminal command. |
| `policy.engine_required` | The active engine cannot decide the call. Fires for the Noop engine on a destructive tool of a protected profile (mainnet or protected testnet), and for V1 engine errors such as a missing or unverifiable policy document. | Report the refusal to the operator. The profile needs a valid V1 policy and admitted context. Do not switch networks. |
| `policy.unexpected_decision` | Forward-compatibility catch-all for an engine decision the gate does not recognize. Fail-closed. | Treat as a hard refusal. Report to the operator; do not retry. |

### Mainnet refusal recovery

`network.mainnet_write_forbidden` identifies a feature-off build, excluded
operation, unavailable mainnet context, or mainnet policy without a protections
table. `network.protected_write_refused` identifies a missing or changed V1
engine, verified policy, enablement, or profile context. The message names the
prerequisite.
CLI engine construction preserves `policy.engine_selection_unsigned`,
`profile.protections_enablement_invalid`, `policy.window_chain_mismatch`, and
`policy.window_chain_unverifiable`.
Enrolled Noop owner discovery preserves keyring codes.
Other failures use `policy.engine_unavailable` or `trustline.policy_engine_unavailable`.
Evaluation failure uses `policy.engine_required`. An accounting error
keeps `policy.accounting_invalid` or `policy.accounting_overflow`.
Unknown decisions use `policy.unexpected_decision`.
Policy denials retain `policy.deny.*`. A balance floor denial retains
`account.unread`, `account.stale`, or `account.floor_refused`.

`network.protected_keyring_backend_unsupported` means
`STELLAR_AGENT_KEYRING_BACKEND` is set to any value. `profile enable-mainnet`
refuses such a process before the keyring initializes. Protected write readiness
refuses it before any signature.
Running `profile enable-mainnet` in any mode and signing transactions, payment authorizations, or SEP-10 challenges on a protected profile require the platform keyring. Do not retry and do
not switch networks. Report it to the operator.

After `network.protected_authorization_refused`, report the refusal to the operator.
Do not switch networks. A retry requires fresh preparation and fresh approval.
The operator reads the failed check in the `precondition` field of the warn-level
log entry `protected authorization refused`. Its `path` identifies the consumer.
The stable snake-case precondition labels are not additional wire codes.
`STELLAR_AGENT_LOG` overrides `RUST_LOG`; the default is `info` on stderr. An
empty value of either counts as unset.

After `profile enable-mainnet` or `profile sign-policy`, restart the MCP server.
Stale policy or enablement reports `network.protected_write_refused` with
`enablement or policy changed, restart the server`. Missing startup authority
instead identifies its prerequisite.

The core and classic MCP message is
`the protected write was refused before submission; nothing was sent`.
For `network.protected_authorization_refused`, the CLI identifies the stage that refused the write.

- At the signature stage, it reports `the protected write was refused; the signature was withheld and nothing was sent`.
- At the submission stage, it reports `the protected write was refused; the submission was refused after signing and nothing was sent`.

Other signature-stage errors append `The signature was withheld and nothing was sent.`
Other post-signing errors retain their outcome semantics. A signer can run
before signature rejection. Submission refusal can follow signing.
A submission timeout has an unknown outcome and requires reconciliation.

Live rejected MCP approvals use `policy.approval_rejected`. An approval held
by a submission receipt uses `policy.approval_consumed`. On standard testnet a
live consumed approval or a protected consumption marker also uses that code,
including after collection or restoration. The protected time floor refuses a restored
payload whose expiry has lapsed with `policy.approval_required`, also on standard testnet
payment, account-creation and trustline commits. It also refuses an approval
that was never spent when its expiry lies at or below the floor, for example
after the clock moves back. On those commits an unreadable or malformed spent
record refuses with `policy.approval_required`. Missing, expired, invalid, or unverifiable approvals
without that evidence use `policy.approval_required`, including expired tombstones.

On a protected profile a commit verifies the consent of the wallet's durable
approval record, never of the approval inbox. A revoked approval
returns `approval.revoked`. A verified approval whose queued consent has no
delivered evidence returns `approval.consent_undelivered`. On such a profile a
repeated proof of a completed payment answers `policy.approval_required`; only a
submission receipt or a proof of another operation answers
`policy.approval_consumed`.
If recording fails after authorization consumption, the wallet keeps the
receipt and reports an unknown outcome. The same `business_id` returns the
stored outcome. Reusing the approval under another `business_id` returns
`policy.approval_consumed`. Check the receipt before retrying.
CLI approval errors use `approval.*` codes.

The x402 payment tools report these mainnet refusals:

- The SEP-10 and identity libraries refuse mainnet in their ordinary entries
  with `sep10.mainnet_signing_forbidden` and `identity.mainnet_signing_forbidden`.
  Both authorized library entries accept a checked testnet context in either build.
  A mainnet context requires `mainnet-write`.
  The identity gate reports `sep10.protected_authorization_refused` from SEP-10
  completion as `identity.protected_authorization_refused`. The MCP tool maps these signing
  and authorization refusals to `network.mainnet_write_forbidden` and
  `network.protected_authorization_refused`, respectively.
- For the plain tool, authorization refusals use
  `network.protected_authorization_refused`. Policy denials keep `policy.deny.*` or the balance floor's `account.*` code.
  Other payment errors keep their own codes.
- For the authenticated tool, authorization, deadline, and margin refusals
  identify the withheld payment payload (`network.protected_authorization_refused`).
  Policy, endpoint identity, readiness (`network.endpoint_not_ready`), clock
  (`wallet.clock_error`), and witness errors keep their codes. Other genuine
  payment-build failures use `x402.payment_build_failed`. Other identity
  failures keep their `identity.*` codes, such as `identity.sep10_auth_failed`
  after a failed challenge submission, or for a challenge that names another
  account than the wallet requested.
- `the mainnet authorization for this SEP-10 authentication was refused; no signed challenge was submitted`
  means the authenticated tool withheld the SEP-10 challenge.
- `the mainnet authorization for this payment was refused; the payment payload was withheld`
  means the authenticated tool withheld the payment payload. On protected testnet, both messages omit the word `mainnet`. A withheld payment
  payload does not establish that no signature exists. The configured RPC can
  already have received the signed authorization during re-simulation.
- Call 2 rechecks the startup binding and refuses a changed one with
  `network.protected_write_refused`: `enablement or policy changed, restart the server`.
  After `profile enable-mainnet` or `profile sign-policy`, restart the MCP server.
- After release authorization is consumed, the tool consumes the pending
  approval. A failed or absent pending-record consume withholds the payload.
  The `payment withheld at terminal approval` prefix marks a refusal after the
  signed re-simulation. Report it to the operator; the payment authorization is
  spent.
- On mainnet a repeated proof of a completed payment answers
  `policy.approval_required`; only a submission receipt or a proof of another
  operation answers `policy.approval_consumed`. For a new payment, run call 1
  again and ask the operator for a new approval.
- After a failed SEP-10 challenge submission, the Message record stays used and
  the approval stays pending. A repeat of the same call 2 refuses with
  `network.protected_authorization_refused`. Run call 1 again and ask the operator
  for a fresh approval.
- A challenge that names another client account refuses before the Message
  record is minted. The approval stays unspent, and the same call 2 can be
  repeated.
- `identity.home_domain_invalid` means `home_domain` is not a lowercase LDH
  name, for example `Anchor.Example.com`. Pass the lowercase domain. On mainnet,
  call 1 refuses it before any approval is stored.

### Mainnet refusal order

The four states below describe the transaction or payment signature.
Authenticated x402 also sends a signed SEP-10 challenge during the second state.
Once that happens, the server holds a signed object even if the payment stays local.
Check the challenge expiration before repeating authentication. Each
item names the checks that can refuse in that state, grouped by class, and the
codes they report. Inside an item, the order of the checks differs by command and
tool.

1. Nothing sent or signed.
   - Entry: the compiled feature, an explicit nondefault mainnet profile with matching stored configuration and an oracle, full mode and keyring access (CLI), the asset and amount (CLI, classic MCP), envelope and address decoding (classic MCP).
   - Policy: the V1 engine; the CLI, classic MCP, and x402 also check the verified policy and enablement here.
   - URL: client construction and its credential (CLI, classic MCP, plain x402).
   - x402 reads: Each call of both x402 tools can leave this state before policy evaluation through two unsigned reads. A W payee triggers the endpoint identity request. A first matching rule with `balance_floor` or `minimum_reserve` triggers the payer account read.
   - x402 under RequireApproval: call 1 sends nothing else and ends here. Under Allow, call 1 is the signing call.
   - Plain x402 call 2 sends nothing else before the payment build. Its checks up to there: requirements, `chain_id`, enrollment and address, local policy evaluation, forced approval, the recorded attestation, audit readiness, the signing handle.
   - Authenticated x402 call 2 runs the same checks through the attestation, plus the home domain and the audit pre-flight. It leaves this state at the primary entry readiness check that precedes the SEP-10 identity exchange.
   - Codes: `network.mainnet_write_forbidden`, `network.protected_write_refused`, profile and validation codes, `policy.engine_unavailable` and `trustline.policy_engine_unavailable` (CLI), keyring codes, `network.rpc_unreachable`, `network.rpc_credential_refused`, `simulation.divergence` (classic MCP), JSON-RPC invalid params, `x402.*` requirement codes, `identity.home_domain_invalid`, `policy.approval_required`, `policy.approval_rejected`, `policy.approval_consumed`, `policy.deny.*`, `policy.engine_required`, `policy.unexpected_decision`, `auth.enrolled_*`, `audit.*`, approval-store codes.
2. Unsigned requests sent: the endpoint identity probe, the endpoint readiness reads, account and chain reads, the oracle simulation or latest-ledger read, the unsigned payment simulation (x402).
   - URL: endpoint identity, protocol version.
   - Entry: the remaining input decoding (CLI, classic MCP).
   - Policy: the engine rebuilt after the reconcile pass (CLI), the rebuilt envelope (classic MCP), the policy evaluation, and the fee cap and the operation conditions (CLI, classic MCP). Policy also checks the required witness, the oracle's ledger bound below the threshold on mainnet, and the health read (x402).
   - Pair admission: classic mainnet mint atomically owns the final source and sequence before signing. An unresolved owner refuses with `submission.tx_already_submitted` and only its blocking `details.tx_hash`.
   - Authorization: the attestation or the browser confirmation, audit readiness, the nonce, signer enrollment, the resolver's sealed checks (CLI, classic MCP); the payment intent authorization (x402).
   - Authenticated x402: primary endpoint readiness runs before the bound SEP-10 authentication on the lazily built primary client. The SEP-10 signed challenge then reaches the web-auth server before payment simulation. Payment audit readiness, the signing handle, and payment construction reuse that same primary client.
   - Codes: `network.endpoint_network_mismatch`, `network.endpoint_identity_unavailable`, `network.unsupported_protocol_version`, `network.endpoint_not_ready` (CLI, classic MCP prepares/commits, x402), `wallet.clock_error`, `network.rpc_credential_refused`, `network.rpc_unreachable` (authenticated x402), read codes, keyring codes, `simulation.divergence`, `network.mainnet_write_forbidden` (CLI), `network.protected_write_refused` (CLI, x402), `profile.protections_enablement_invalid`, `policy.engine_unavailable`, `trustline.policy_engine_unavailable`, `policy.deny.*`, `account.*`, `policy.engine_required`, `policy.unexpected_decision`, fee-cap codes, `trustline.*`, `network.witness_unavailable`, `approval.presence_*`, `policy.approval_required`, `policy.approval_rejected`, `policy.approval_consumed`, `audit.*`, `nonce.*`, `auth.enrolled_*`, `identity.*`, `x402.rpc_simulate_failed`, `x402.unexpected_auth_entries`, `x402.invalid_asset_address` (authenticated x402), `x402.payment_build_failed` (authenticated), `submission.tx_already_submitted`, `network.protected_authorization_refused`.
3. The transaction or payment is signed locally and remains in the wallet.
   - Authorization: the signer and the signature check.
   - Submission (CLI, classic MCP): the shared checks before the send: authorization, envelope shape, endpoint identity recheck, signature network binding, transaction hash, pre-send record, consumption proof.
   - x402: the entry signature, the post-sign `getLatestLedger` headroom check (protected/mainnet), wall-clock `send_by_ms` recheck, the audit row, intent consumption, and the exposure write before signed re-simulation.
   - Codes: `network.protected_authorization_refused`, `network.endpoint_not_ready`, `wallet.clock_error`, keyring and signer codes, `audit.*`, `protocol.xdr_codec_failed`, endpoint and protocol codes, `submission.record_unavailable`, `submission.tx_already_submitted`, `policy.deny.*`, `x402.transaction_build_failed`, `x402.payment_build_failed` (authenticated).
4. Signed material sent.
   - Submission (CLI, classic MCP): the send and the confirmation; reconcile an unknown outcome.
   - x402: the signed re-simulation sends the signed authorization to the configured RPC (checking the unchanged wall-clock `send_by_ms` before the first request and each busy retry). The wallet checks the answer, obtains the release authorization and encodes the payload. It checks the wall-clock `send_by_ms` bound before consuming the release authorization and again after consuming any pending approval. It reads no ledger after exposure. The release write must succeed before the caller receives the payload.
   - Codes: `submission.*`, `x402.rpc_simulate_failed`, `x402.transaction_build_failed`, `x402.unexpected_auth_entries`, `x402.payment_build_failed` (authenticated), encoding codes, approval-store codes, `wallet.clock_error`, `network.protected_authorization_refused` (payload withheld).

A code can appear in more than one state. For the plain x402 tool, the message
prefix names the stage: `payment withheld before signed transmission`,
`at intent transmit gate`, `after intent authorization`, `at payload encoding`,
`at payload release`, `at terminal approval`, or `while recording release`.
A withheld payment payload
does not mean the configured RPC saw no signed authorization. For authenticated
x402, a refusal after the identity exchange does not mean the web-auth server
saw nothing: the wallet can already have submitted the signed SEP-10 challenge.

After the signed simulation starts, each protected x402 error reply appends
`; the signed authorization may have reached the configured RPC and is valid
through ledger <L>`. The error details name `signature_expiration_ledger`.
The `x402_payment_authorized` row alone proves only that the gate recorded the authorization. The authorization can still settle until ledger
`L`, so a new payment for the same resource before then can pay twice. Wait
until the network passes ledger `L`, or ask the resource server whether the
payment settled, before paying again.

Both x402 tools report these message prefixes. For authenticated payments,
the signed SEP-10 challenge can leave before the wallet signs the payment.
The `failure_stage` in the `x402_authorization_withheld` audit row describes
only the payment.

| Reported marker | Kind | State when the check refused |
|---|---|---|
| `payment withheld before signed transmission` | message prefix | Nothing sent or signed, unsigned requests sent, or signed locally |
| `payment withheld before payment transmission` | message prefix | The signed sign-in challenge left the wallet. No signed payment left. |
| `payment withheld at intent transmit gate` | message prefix | The wallet signed the payment locally and withheld it. The authenticated tool already sent the signed challenge. |
| `payment withheld after intent authorization` | message prefix | The signed simulation started. |
| `payment withheld at payload encoding` | message prefix | Signed material sent |
| `payment withheld at payload release` | message prefix | Signed material sent |
| `payment withheld at terminal approval` | message prefix | Signed material sent |
| `payment withheld while recording release` | message prefix | The signed request reached the RPC, but the wallet could not confirm the release write. |
| `anchor_unavailable` | `failure_stage` | Signed locally, no signed material sent |
| `resimulation` | `failure_stage` | Signed material sent |
| `response_processing` | `failure_stage` | No transmission on failed intent consumption or exposure write. Otherwise the RPC may have received signed material. |
| `encoding` | `failure_stage` | Signed material sent |
| `payload_release` | `failure_stage` | Signed material sent |
| `terminal_approval` | `failure_stage` | Signed material sent |
| `release_record` | `failure_stage` | Signed material sent. Release could not be confirmed. No signature returned. |


### Library and substrate refusals

Wallet entry guards and library boundaries have distinct codes.
Setup and policy cannot admit excluded signing surfaces.

| Code, reason, or message | Meaning |
|---|---|
| `network.protected_write_refused` | A write on a protected profile (mainnet or protected testnet) lacks its V1 engine, verified policy, enablement, or profile context, or one of them changed since the start. Report the prerequisite that the message names to the operator. |
| `network.protected_authorization_refused` | An authorization on a protected profile does not match its action, or a fact it binds no longer holds. An x402 payment whose deadline or margin check fails also answers this code, on every profile, standard testnet included. Report the refusal to the operator. A retry requires fresh preparation and fresh approval. |
| `network.protected_keyring_backend_unsupported` | A protected profile requires the platform keyring, and `STELLAR_AGENT_KEYRING_BACKEND` is set. Do not retry. Report it to the operator. |
| `network.witness_unavailable` | A required independent witness cannot be established. Resolver-detected witness gaps instead use `network.protected_authorization_refused`. |
| `wallet.clock_error` | The authorization clock cannot provide a valid time. |
| `network.witness_unavailable`: `cross-check refused: the transaction's {part} does not match the observations the witness compares` | The witness binds another envelope or intent. The message names `source`, `sequence`, `operation`, `memo`, `value`, `envelope`, or `authorization` as `{part}`. The wallet refuses signing and sending. Build the action again. |
| `validation.protected_secret_env_refused` | A protected profile (mainnet or protected testnet) was given a runtime environment-seed flag (`--secret-env`, `--deployer-secret-env`, `--signer-secret-env`, or `--rule-signer-ed25519-secret-env`). Protected runtime signing reads no seed from the environment; on `pay`, `claim`, and `accounts create`, omit the flag to sign with the enrolled seed in the keyring, or pass `--sign-with-ledger`. The refusal occurs before identity preflight, the write context, any keyring or environment read, or any request. The startup advisory can still read and append to the local audit log. |
| `wallet.process_hardening_failed` | On Linux the CLI or the MCP server could not mark its process non-dumpable; the command did not run or the server did not start. The message names the `errno`. The CLI prints an envelope on stdout; the server prints one line on stderr and exits `1`. A sandbox that blocks `prctl` causes it. |
| `wallet.runtime_unavailable` | The CLI could not start its async runtime; the command did not run. |
| `sep10.challenge_request_mismatch` | The server's challenge names another account or memo than the wallet requested. Nothing is signed. The identity gate reports it as `identity.sep10_auth_failed`. Report it to the operator of the server. |
| `sep10.network_passphrase_mismatch` | The server answers for another Stellar network. The identity gate reports it as `identity.sep10_auth_failed`. Check the profile's network and the `home_domain`. |
| `sep10.protected_authorization_refused` | The authorized SEP-10 completion refuses before it submits a signed challenge. Report the refusal to the operator. |
| `identity.protected_authorization_refused` | The identity gate reports `sep10.protected_authorization_refused` under this code. Report the refusal to the operator. |
| `sep43.signer_unavailable` | The signer cannot use its key, for example because the keyring is locked. The message names the cause. Report it to the operator. |
| `sep43.mainnet_signing_forbidden` | An ordinary SEP-43 library signing path refuses mainnet. |
| `sep43.protected_signing_forbidden` | The SEP-43 library transaction, auth-entry, and message methods refuse a protected testnet profile. |
| `sep43.protected_authorization_refused` | The authorized SEP-43 primitive refuses its bound checked Testnet or Mainnet authority. Public SEP-43 signing tools refuse both mainnet and protected testnet. |
| `sep45.mainnet_signing_forbidden` | SEP-45 refuses mainnet signing in either build. |
| `sa.quorum.mainnet_write_forbidden` | Smart-account quorum writes refuse a mainnet passphrase before they compare networks. Shown inside `sa.auth_entry_construction_failed`. |
| `sa.quorum.network_mismatch` | The passphrase of a smart-account quorum write is not mainnet and differs from the simulation's network. Shown inside `sa.auth_entry_construction_failed`. |
| `sa.credentials.mainnet_write_forbidden` | CLI smart-account credentials refuse mainnet writes. |

### Policy and setup diagnostics

These are policy-library and setup codes. CLI engine construction preserves
`policy.engine_selection_unsigned`, `profile.protections_enablement_invalid`,
`policy.window_chain_mismatch`, and
`policy.window_chain_unverifiable`. Enrolled Noop owner discovery preserves keyring codes.
Other build failures use `policy.engine_unavailable` or `trustline.policy_engine_unavailable`.

| Code | Meaning or remedy |
|---|---|
| `policy.engine_selection_unsigned` | The profile engine selection lacks matching owner authorization. Sign the V2 `engine` selector with `profile sign-policy --profile <NAME> --secret-env <VAR>`, then set the matching profile selector and restart MCP. Both `v1` and `noop` require this ceremony. |
| `profile.reset_window_state_owner_required` | A pin or enrolled owner requires an owner signature, including without mainnet enablement. Run reset with `--owner-secret-env <VAR>`. Use the pinned owner, or the enrolled owner when no pin exists. |
| `policy.engine_required` | Noop refuses a destructive tool on a protected profile, on mainnet or testnet. Surface entry checks can refuse earlier. |
| `policy.engine_unavailable` | The policy engine cannot be built. Both builds refuse `test_owner_key` before pin advancement when a protected v2 policy carries either protections table. |
| `policy.protections_table_on_standard` | The policy contains `[protections]` or `[mainnet]` on a standard testnet profile. |
| `policy.protections_chain_mismatch` | Protected testnet refuses an absent protections table or an absent `chain` key. A supplied `chain` must match the actual profile chain. Mainnet permits an absent table chain. |
| `policy.sequence_rollback` | The policy is older than the installation pin, or uses v1 after a pin exists. |
| `policy.pin_absent` | An installation with an enablement nonce has no readable pin, so every protected write and `profile enable-mainnet` refuse; no wallet command establishes a missing pin. Not agent-recoverable. When the message names a missing policy-state lock file, the pin entry still exists: a command that builds the V1 policy engine, such as starting the MCP server, recreates the lock file, and the nonce stays. When the pin itself is missing, the operator removes the keyring entry with service `stellar-agent-policy-window-<NAME>` and account `default-mainnet-enablement` with the platform keyring tool, runs `profile enable-mainnet --profile <NAME>`, which pins the installed signed policy and stores a new nonce, and signs the rebound policy at a higher sequence. That enablement trusts the installed signed policy and its owner, as a first enablement does. |
| `policy.owner_rotation_required` | A higher sequence changes owner without a previous-owner statement. Sign with `--previous-owner-secret-env` and install the policy before enrollment. |
| `policy.owner_rotation_invalid` | The statement names other owners or does not verify for this policy body. Review and sign it with the pinned owner's seed. |
| `enroll_owner_key.rotation_statement_required` | Enrolling a key other than the pinned owner requires an installed policy signed by the new owner and carrying a valid statement from the pinned owner. The message names the cause. No owner entry changes. Re-enrolling the pinned owner key needs no statement. Lock, pin, keyring and policy errors keep their own codes. |
| `policy.sequence_fork` | The pinned sequence has a different digest or owner. |
| `policy.state_lock_busy` | The state lock remains held through the bounded acquisition attempts. |
| `policy.state_lock_io` | The lock cannot be opened. The detail identifies the I/O failure. |
| `policy.protected_minimum_unmet` | A protected version 2 policy with a protections table fails a named minimum requirement, in either build. |
| `policy.pin_unusable` | The installation pin cannot be read or is malformed. |
| `profile.protections_enablement_invalid` | The message names the failed binding: `mainnet_table`, `profile`, `source`, `default`, `on_disk`, `chain_id`, `on_disk_host`, `merged_host`, `on_disk_oracle_host`, `merged_oracle_host`, `oracle_provider`, `endpoint_host`, `oracle_host`, `nonce`, or `nonce_digest`. If a standard session finds that the stored profile now has mainnet protections, restart the command or server. |
| `profile.enable_protections_profile_flag_required` | Supply an explicit `--profile`. |
| `profile.enable_protections_default_refused` | Select a dedicated profile whose name is not `default`. |
| `profile.enable_protections_not_protected` | Select a protected profile with an explicit nondefault name. |
| `profile.enable_protections_precondition` | A ceremony prerequisite or effect failed. The message names the failed check with its accepted form or cause, or carries the underlying error text. |
| `profile.protected_oracle_required` | The protected profile sets no `oracle_provider_url`. Enablement refuses before any keyring read, and every protected write before any signature; the MCP server applies an oracle change from its next start, where a removed oracle fails the enablement with `on_disk_oracle_host`. Set `oracle_provider_url` and its `providers.oracle` record in the profile file. |
| `profile.enable_protections_nonce_exists` | Use `--rotate` to replace the installation nonce. |
| `sign_policy.sequence_exhausted` | The maximum of body and pinned sequence is `i64::MAX`. |
| `profile.bind_signer_protected_required` | `profile bind-signer` requires a protected profile. Select one; a standard testnet profile needs no binding. |
| `profile.enroll_signer_identity_incomplete` | Follow the reported repair or enrollment remedy. |
| `enroll_signer.repair_unpinned` | Identity repair requires the stored public-key pin. |
| `enroll_signer.identity_conflict` | The stored identity conflicts with the enrolled signer. |
| `auth.enrolled_identity_unusable` | `missing` means no record beside the seed, as an interrupted enrollment leaves it; `bound_elsewhere` means another profile or chain; `unbound` means no owner binding for a protected profile; `owner_required` means the protected check ran without an established owner; `owner_mismatch` means another owner; `binding_signature_invalid` means the owner signature does not verify. `public_key_mismatch` means the source is not the enrolled signer; `fee_source_mismatch` means a fee bump's fee source is not. The message names the remedy for its reason. For `public_key_mismatch` and `fee_source_mismatch` it names the enrolled signer address: pass that address as the source. On the CLI it also names the verb's source flag: `--source` on `pay` and `claim`, `--from` on `trustline`, and `--sponsor` on `accounts create`. For `missing`, `malformed`, `unsupported_version`, `malformed_key`, and `unsupported_role` it names `stellar-agent profile enroll-signer --profile <NAME> --repair-identity`. For `unbound`, `owner_mismatch`, and `binding_signature_invalid` it names `stellar-agent profile bind-signer --profile <NAME> --owner-secret-env <VAR>`; run it with the established owner. The other reasons name no command. Use the original profile for a foreign binding. Ledger enrollment is unavailable. |
| `profile.reset_window_state_newer_version` | This build cannot reset an unsupported newer state format. |
| `profile.reset_window_state_owner_mismatch` | The supplied seed must derive to the selected owner. The pin takes precedence over the enrolled key. |
| `sign_policy.owner_key_older_form` | Enroll the owner public key again with `profile enroll-owner-key --force`. |
| `policy.window_state_unverifiable` | Protected profile state (mainnet or protected testnet) cannot be verified in either build. No verb recovers such state; create a profile under a new name. |
| `policy.window_chain_mismatch` | The profile network disagrees with authenticated spending state. Restore the profile's network, or create a profile under a new name. |
| `policy.window_chain_unverifiable` | Spending state lacks complete authenticated network provenance. No verb recovers such state; create a profile under a new name. |
| `profile.reset_window_state_open_authorizations` | Effective open or claimed authorizations prevent reset on any network in either build, including after disabling protections. |
| `reset.operations_open` | Nonterminal operations prevent reset until each ends. |
| `reset.approvals_pending` | Pending approvals prevent reset until each ends. |
| `profile.reset_window_state_signature_invalid` | The owner's signature does not verify over this reset. Run the reset again with the selected owner's seed in `--owner-secret-env`. |
| `policy.reset_consent_replayed` | The latest reset already consumes this request id. Run the reset again; each run signs a fresh reset statement with a fresh request id. |
| `approval.presence_required` | Protected consent requires a verified assertion from an approval credential in the owner-signed policy. Protected testnet refuses `approve --yes` with this code before store access. An ordinary approval also refuses with it when the stored profile was protected after the prompt or page was opened. |
| `approval.presence_policy_unavailable` | The current owner-signed protected policy cannot be verified, lists no approval credential, or changed since the consent was recorded. |
| `approval.presence_policy_busy` | `approval.presence_policy_busy` means another request keeps the policy-state lock, the passkey records or the approval store in use; the listener returns retriable HTTP 503 `store_busy`; retry the operation. |
| `approval.listener_policy_stale` | The approval listener serves an earlier owner-signed protected policy; restart it under the current policy. |
| `approval.origin_signed_remote` | The owner-signed policy serves protected consent at its approval origin; approve there. |
| `approval.presence_remote_unsupported` | Protected remote approval requires a signed approval origin. |
| `approve.remote_tls_unavailable` | Configure both TLS paths and a readable, matching PEM pair; the message names the field. |
| `approval.cert_pin_mismatch` | The served leaf key differs from the policy's SPKI pin. |
| `approval.origin_profile_mismatch` | The profile RP differs from the signed origin's host. |
| `approval.listener_busy` | The configured socket is occupied; use the running inbox. |
| `approve.yes_refused_on_mainnet` | On mainnet, `--yes` refuses before store access in either build. |
| `approve.operator_open_protected_required` | `approve` and `approve serve` take `--open-by-operator` only on a protected profile. On standard testnet, omit the flag. |
| `accounts.create.generate_requires_json` | `accounts create --generate` with `--output table` refuses before any effect, because only JSON output holds the new secret key. Omit `--output table`. |
| `accounts.create.generate_refused_on_protected` | Creation on a profile with mainnet protections requires a destination public key. Generated keys are for standard testnet. |
| `approval.presence_invalid` | The passkey assertion fails verification; start a fresh consent. |
| `approval.presence_changed` | The pending request or policy differs from the displayed consent; reload it. |
| `approval.presence_expired` | The presence deadline expires; start a fresh consent. |
| `approval.presence_consumed` | The challenge is consumed; start a fresh consent. |
| `approval.presence_unavailable` | The presence ceremony cannot start or complete, or the approval summary cannot be shown on stderr; check the terminal, the local browser and the authenticator. The consent page binds `127.0.0.1` and `[::1]` on one port, so a host without IPv6 loopback cannot start it. |
| `approval.presence_canceled` | The presence ceremony is canceled; no approval is recorded. |
| `approval.presence_browser_required` | The ceremony requires a local browser; no approval is recorded. |

### Policy denial codes

| Code | Meaning |
|---|---|
| `policy.deny.asset_not_allowlisted` | Asset outside the rule's allowlist. |
| `policy.deny.per_tx_cap_exceeded` | Transaction cap exceeded. |
| `policy.deny.per_period_cap_exceeded` | Period cap exceeded. |
| `policy.deny.rate_limit_exceeded` | Rate limit exceeded. |
| `policy.deny.counterparty_denied` | Counterparty restriction failed. |
| `policy.deny.minimum_reserve_breached` | Minimum reserve breached. |
| `policy.deny.owner_signature_stale` | Owner signature stale. |
| `policy.deny.no_matching_rule` | No rule matches this policy-tool name and action. |
| `policy.deny.counterparty_kind_unsupported` | Counterparty kind cannot be evaluated. |
| `policy.deny.evaluation_error` | Policy evaluation failed. |
| `policy.deny.unsizable_value_effect` | Value effect cannot be sized. |
| `policy.deny.explicit_rule_deny` | Matching rule denies the action. |
| `policy.deny.inner_invocation_count_cap_exceeded` | Invocation-count cap exceeded. |
| `policy.deny.bundle_aggregate_cap_exceeded` | Bundle aggregate cap exceeded. |
| `policy.deny.bundle_contains_generic_kind` | Bundle contains a generic invocation kind. |
| `policy.deny.bundle_denied` | Bundle restriction failed. |
| `policy.deny.quorum_not_satisfied` | Required quorum absent. |
| `policy.deny.home_domain_not_resolved` | Required home domain unresolved. |
| `policy.deny.sep10.session_missing` | Required SEP-10 session absent. No command or tool of this wallet supplies a login session. |
| `policy.deny.sep45.session_missing` | Required SEP-45 session absent. No command or tool of this wallet supplies a login session. |
| `policy.deny.unlisted_budget_exceeded` | Unlisted-recipient budget exceeded. |
| `policy.deny.total_budget_exhausted` | Total allocation exhausted. |
| `policy.deny.memo_binding_mismatch` | Bound memo missing or different. |
| `account.unread` | Floor account read or exposure coverage unavailable. |
| `account.stale` | Floor account read too old. |
| `account.floor_refused` | Native balance floor would be breached. |

## Network-binding codes (submit layer)

Before it sends, the submit layer asks the RPC endpoint which network it serves
and which protocol it runs, and binds the submission to that answer, not to the
declared network or `chain_id`. It then verifies every signature on the envelope
against the network the endpoint reports. The classic payment, sponsored
account creation, trustline, claim, and pool paths ask the same question
earlier, after entry admission and before their first read. They ask on the
client that sends. MCP simulate tools ask on their own client on testnet and in
builds with `mainnet-write`. Without that feature, the four classic prepares
refuse a mainnet profile at entry with `network.mainnet_write_forbidden`, before
any endpoint request. The pay, create-account, trustline,
and claim commit tools ask it before the single-use nonce is burned, so a
refusal at that check leaves the nonce usable. A refusal by the submit layer's
own check comes after the nonce is consumed.

Look for "A signed object left the wallet" after a failed transaction send,
smart-account write, deployment, `pool init`, MPP charge or x402 payment.
Use `stellar_transaction_status` with the business ID or `stellar-agent tx status`
with the transaction hash when available. Without a status, check the
signature expiration ledger or time before retrying. For an
authenticated x402 payment, also check whether the sign-in server received
the signed SEP-10 challenge. A payment refusal alone cannot tell you that.

| Code | Meaning | Agent action |
|---|---|---|
| `network.endpoint_network_mismatch` | The endpoint serves a different network than the one declared (an RPC URL and a `chain_id` / network passphrase that disagree). | Do not retry as-is. Report to the operator: the profile's `rpc_url` and its network do not name the same chain. |
| `network.endpoint_identity_unavailable` | The endpoint's network identity could not be established within the check's deadline, or its `getNetwork` answer did not parse. A transport failure is retried with bounded backoff; an answer with broken JSON or wrong fields is not retried. A body that starts with neither `{` nor `[`, such as HTML or an empty body, counts as a transport failure. The probe never falls back to the declared network. | Treat the endpoint as unusable and surface it to the operator; do not switch to a different endpoint on your own. |
| `network.pre_send_timeout` | A read the submit layer makes before the send, the endpoint identity probe or the signer-set read, did not answer within the 30-second pre-send budget. The message names the read. `--timeout-seconds` and `submit_timeout_seconds` do not change the budget. | No transaction send starts. An exposed signing intent can still retain a receipt, reservation and spent approval. Reconcile any retained submission before retrying. Otherwise check signature expiry before retrying; report a persistent refusal to the operator. Do not switch endpoints on your own. |
| `network.endpoint_not_ready` | The endpoint reports a status other than healthy, its latest-ledger read failed, or its latest ledger closed more than 60 seconds from the host clock. The message names the reason. Classic MCP prepares and commits, CLI `pay`, `claim`, sponsored `accounts create`, and `trustline`, and both x402 payment tools run this check before operating reads, SEP-10/admission, and signing; protected/mainnet x402 can also return it on an in-budget endpoint failure during the post-sign `getLatestLedger` headroom read (before transmission or exposure). | No classic transaction or payment payload was sent. On protected/mainnet x402, the post-sign headroom check can return this code after local signing (before transmission or exposure, invalidating the unconsumed authorization); on authenticated x402, a post-SEP-10 refusal can occur after the server received the signed challenge. Check its expiration before retrying; if the refusal persists, report the reason to the operator and check the host clock. Do not switch to a different endpoint on your own. |
| `network.rpc_credential_refused` | RPC credential invalid or rejected. | See below. |
| `network.unsupported_protocol_version` | A protected profile probe reports a version outside this release's supported range, protocols 29 and 30. The message names the version and range. Standard testnet and matching custom-passphrase probes warn outside the range. Ordinary submission refuses mainnet before this check. | Report the version to the operator; do not switch to a different endpoint on your own. |
| `network.envelope_signed_for_mainnet` | A signature fails under the endpoint network and verifies under mainnet. | Do not retry; the envelope cannot be relayed onto this chain. Re-run the simulate step for the intended network. |
| `network.envelope_signature_unverifiable` | A signature verifies under neither the endpoint's network nor mainnet, or no eligible ed25519 signer accounts for it (hash-x and pre-auth-tx signers contribute no ed25519 key). | Do not retry the same envelope. Re-run the simulate step and sign with a key the source account lists as a signer. |
| `network.envelope_unsigned` | The envelope carries no signature, or on a fee-bump the outer or the inner transaction carries none; typically a build-only envelope handed straight to a submit step. | Sign the envelope first, then submit. On a fee-bump, both the inner transaction and the fee source must sign. |
| `network.account_not_found` | A transaction-source or operation-source account on the envelope is absent from the ledger, so its signer set cannot be read. Both SEP-43 transaction tools read it before the policy decision. The SEP-43 transaction and auth-entry tools also refuse with it when the wallet account of a payment decision is absent. An absent recipient does not refuse. | For SEP-43, these checks precede signing. Confirm the account exists and is funded on the target network. |

`network.rpc_credential_refused` means that the credential is empty, exceeds 1024
bytes, or holds a control character. For a path placement it also means a value of
`.` or `..`, which a URL path drops. An endpoint that answers a read or a simulation
with HTTP 401 or 403 reports the same code, and the read is not retried.
A send answered that way reports `submission.tx_timeout` with the transaction hash.
The confirmation poll asks again until the submit timeout and then reports that code.
A signed request may already have reached the endpoint.
Report it to the operator, who reruns
`stellar-agent profile enroll-rpc-credential --profile <name> --role <role> --force` and checks the
placement against the provider's documentation.

For the x402 payment tools, initial primary identity and operational readiness
checks precede SEP-10 and spending admission, so an initial refusal occurs
before the SEP-10 challenge and before the payer signs. A later post-SEP-10
readiness refusal precedes the payer signature, though the SEP-10 challenge
can already have been signed and submitted. On protected/mainnet x402, an
in-budget endpoint error on the post-sign `getLatestLedger` headroom check can
also return `network.endpoint_not_ready` after local signing, before
transmission or exposure (invalidating the unconsumed authorization).

## Friendbot code

| Code | Meaning | Agent action |
|---|---|---|
| `network.friendbot_account_already_funded` | Friendbot answers HTTP 400 containing `already funded` or `createAccountAlreadyExist`, ignoring ASCII case. The account holds the starting balance or exists from an earlier creation attempt. `stellar-agent friendbot`, `accounts create --fund-with-friendbot`, and `stellar_friendbot` report it; the message names the account. | Check the account balance before continuing. Use that account, or fund a new one if you need a fresh account. |

## Claimable-balance codes

| Code | Meaning | Agent action |
|---|---|---|
| `claim.invalid_balance_id` | The balance id is not the 72-hex V0 form, the bare 64-hex hash, or a `B...` strkey. | Correct the id; it is checked before any request. |
| `claim.balance_not_found` | No claimable balance exists for this id; it may be claimed or the id may be incorrect. | Verify the balance id and network. Do not retry an already claimed balance. |
| `claim.not_claimant` | The source account is not a claimant on the balance. | Use a claimant account as the source. |
| `claim.predicate_not_satisfied` | The claimant's predicate does not hold now; the message names the outer limits of the claimability window when they are known. | Retry inside the window. Do not retry when the message says that the conditions can never be met. |

## Submission codes (unresolved outcomes)

The shared submission recorder writes a receipt before sending a transaction.
It reserves spending when the profile's policy produces window entries and writes a `value_action_pending` row when an audit writer is available.
A submission whose outcome never comes back keeps that record, and the codes
below report one. Three of them carry an `error.details` object with the full
transaction hash the message redacts.

The rule for all of them is the same: **reconcile, never rebuild or resubmit.**
At most one transaction per source account and sequence can ever apply, and the
wallet cannot tell whether the recorded one did. On standard testnet, a second
submission at that sequence is refused while the first one's receipt remains
pending; on mainnet, any unresolved owner (receipt or claimed authorization
without checked release evidence) refuses before signing with
`submission.tx_already_submitted`, carrying only the blocking owner's
`details.tx_hash` and `retry_time_unavailable: "MissingBound"`, even after a
primary-only success report, failure report, accounting expiry, or operator
clear. A different fee does not get around it. No recovery path sends a
transaction again.

| Code | Meaning | Agent action |
|---|---|---|
| `submission.intent_record_unavailable` | Intent recording is unavailable for a smart-account signing. Existing exposed charges remain. | Report it to the operator. Retry after the repair. |
| `submission.intent_binding_mismatch` | A signing request or final transaction differs from its admitted intent. Existing exposed charges remain. | Report it to the operator. Do not resubmit that transaction. |
| `submission.tx_timeout` | The submission ended without a confirmed outcome: the deadline passed, the endpoint reported an unexpected status, or a transport failure struck during or after the send. On a mainnet profile it also reports a refusal the primary endpoint reported, and a failure the primary reported that the oracle at the signed oracle host did not confirm for the same transaction hash. Protected testnet follows the same rule. The transaction may still apply. The message says to settle it by its transaction hash and not to resubmit. `details` carries `tx_hash`, `timeout_seconds`, `outcome: "unknown"`, `reconcile_with`, and `envelope_hash` where the reporting surface holds the signed bytes. | Call `stellar_transaction_status` with `details.tx_hash` (CLI: `stellar-agent tx status <HASH>`). Do not re-simulate, rebuild, or resubmit. |
| `submission.tx_already_submitted` | An unresolved mainnet owner already holds this source and sequence, or an ordinary pending receipt or spending-window record refuses replay. Mainnet pair admission refuses before signing. A signed simulation can precede a testnet refusal. `details.tx_hash` names the transaction to reconcile. | Reconcile `details.tx_hash` first. On mainnet only checked evidence for that receipt identity releases its source and sequence. A terminal display status or operator clear does not release the pair. Standard testnet retains the pending-only rule. A fresh simulate-and-commit must still pass the spending window's duplicate and cap checks. |
| `submission.hash_mismatch` | The endpoint reported a transaction hash that does not describe the transaction that was sent. `details` carries both hashes. | Reconcile `details.tx_hash`. Report the mismatch to the operator: the endpoint is not describing what it was handed. |
| `submission.record_unavailable` | A receipt, spending-window, or audit-record failure. A signed simulation can precede this error. A pending-row anchor failure carries `audit.tip_anchor_unavailable` in the message. During status recovery, it concerns an existing submission and does not establish whether it was sent. From `stellar_sep43_sign_transaction`, it means the approval could not be spent, so no signature was returned. | Report to the operator. After repair, repeat `stellar_transaction_status` for an existing submission; do not rebuild or resubmit it. Retry submission only when the failure precedes exposure and every send. |
| `submission.tx_malformed` | The endpoint refused the transaction outright, reporting a validation error for the envelope (for example the fee was below the current floor). The wallet never sends those bytes again. A reported failure or missing transaction does not release possible spending: the record stays `pending`. Unlinked window entries keep counting through their accounting horizon or, without a time bound, until the operator clears them with both acknowledgement flags. Classified bound signed-intent window legs retain their ledger-witness horizon after clear. Intents without an authenticated purpose or execution bound count indefinitely. On a mainnet profile a refusal is reported as `submission.tx_timeout` instead, because no second endpoint confirms it. | The error carries no `details` object. Report it to the operator. Once the accounting horizon has passed or the operator has cleared the record, a fresh attempt must still pass the spending window's duplicate and cap checks. Do not resubmit the same bytes. |
| `policy.approval_consumed` | The approval presented was already spent. A classic approval was spent on a submission. A `stellar_sep43_sign_transaction` approval is spent before the signature is returned; a tombstone write failure after the protected marker is written withholds the signature (`submission.record_unavailable`) while leaving the approval spent. A `stellar_rule_create_commit` approval stays unspent on refusals of the audit outbox drain, signer load, manager build, and local install checks (run without taking a rule lock), and is spent before rule locks, deadline-bounded baseline reads, signing, and RPC calls start, so any post-spend refusal (including `rule_lock`, `baseline_read`, signer, or RPC failures) leaves it spent. A consumed x402 approval cannot be replayed. Its stored digest identifies the final envelope for protected payments or signed authorization entries on standard testnet. It is not a chain transaction hash. On a protected profile the code also answers a proof of another operation, such as a call under another `business_id`. | Do not re-present the same approval. For another operation, present it only under the `business_id` of the call that prepared it. For a classic approval, check that transaction's status before asking for the action again. For `stellar_sep43_sign_transaction`, request a new approval if the signature was withheld. For `stellar_rule_create_commit`, list the account's rules before proposing again. For an x402 payment, request a new payment intent with call 1 and a fresh approval. |

For `pay`, `claim`, sponsored `accounts create`, and `trustline`, `--timeout-seconds` bounds the send and the confirmation poll.
Each CLI endpoint identity check and each readiness check gets its own 30-second budget.
The submit layer starts a separate 30-second budget shared by its endpoint identity probe and signer-set read.
Source-account reads that use the readiness deadline share that check's budget.
These budgets do not cover every read before signing.
On a protected profile, an earlier signed send-by deadline ends the submit layer's budget first and returns `network.protected_authorization_refused`.
`network.pre_send_timeout` means no transaction is sent.
A send timeout can leave a transaction that succeeds later.
`--timeout-seconds 1` can return `submission.tx_timeout` even when the transaction succeeds.
Check recovery with [`stellar-agent tx status <HASH>`](cli-reference.md#tx-status-hash-flags) or the MCP tool `stellar_transaction_status`.
Checked recovery requires evidence from the primary RPC (`rpc_url`) and the settlement oracle (`oracle_provider_url`).
`secondary_rpc_url` names a separate endpoint role.
A `NOT_FOUND` answer alone neither allows a retry nor releases the spending reservation.

What `stellar_transaction_status` reports, and what it means:

A single endpoint's reported failure or absence alone releases no possible spending.
The endpoint-report cases below apply without a checked recovery decision.

- On testnet, `chain_status: "SUCCESS"`: the endpoint reports that the payment went
  through. Report it as done. A time-bounded spend keeps counting through the
  transaction's accounting horizon, and no submitted row is written. A standard-testnet
  classic envelope carries no time bound, so the hold of a standard-testnet commit that
  reserved spending stays open, with `record.reservation_open: true`, until the
  operator clears it with both acknowledgement flags. A commit that reserved
  nothing answers `record.reservation_open: false`.
- On testnet, `chain_status: "FAILED"`: the endpoint reports that the transaction applied
  and failed. The record keeps its status, and the reservation keeps counting
  through its accounting horizon. Without a time bound, an unlinked window entry counts until the
  operator clears it with both acknowledgement flags.
- On testnet, `chain_status: "NOT_FOUND"` with `record.status: "pending"`: nothing is
  established. The transaction can still apply. Wait and call again.
- On a mainnet profile, an authenticated classic attempt reports `chain_status`
  from cached recovery evidence, or `UNKNOWN` without it, and sends no
  additional transaction lookup. Its `recovery` field carries each attempt's
  typed result: `Included`, `NeverApplicable`, or `NeedsEvidence`. A checked
  first automatic recovery run waits until six seconds past a finite,
  representable maxTime expiry. Otherwise it waits until `send_by_ms`.
  Recovery treats zero, `u64::MAX` and an overflowing expiry as untimed.
  Untimed attempts use hash-pair inclusion checks and cannot establish non-inclusion. The decision needs identical answers from the
  primary endpoint and the oracle, and the profile's audit writer.
  Checked success projects a `success` receipt; checked failure projects `failed`.
  Checked non-inclusion projects `ambiguous` with `accounting.released_on_evidence`.
  These decisions govern accounting and audit obligations. Every wallet-owned
  mainnet subject without a checked decision, including orphan receipts,
  cleared receipts, claims without receipts, and unenabled profiles, reports
  `UNKNOWN` without falling back to a primary-only answer; only an unrecorded
  hash uses the primary lookup. The legacy reconciliation pass keeps unexpired
  mainnet reservations pending without a chain request.
  For a mainnet target and a testnet target that opened protected, reconciliation
  runs only after the enablement verifies. In the CLI, a testnet target that opened
  standard needs no enablement. When `rpc_url` was moved to another host, or `oracle_provider_url` was moved or removed,
  the CLI refuses a target that opened protected
  with `profile.protections_enablement_invalid`. A running server on an enabled
  protected profile refuses every target that has a transaction hash
  with `network.protected_write_refused`. A target without one answers before the check.
  For a target that opened protected, a profile without an enablement record uses checked stored evidence, or `UNKNOWN` for a wallet-owned mainnet or protected testnet subject; only an unrecorded hash uses the primary lookup, keeping the receipt status and the reservation. A time-bounded
  reservation ends at its accounting horizon. Once its execution bound has
  passed, an eligible receipt clears with `stellar-agent tx receipt clear
  <ENVELOPE_HASH> --acknowledge`, and the bounded spend stays charged through
  the horizon. An untimed hold clears with `--acknowledge
  --acknowledge-unbounded`.
- A testnet operation or tombstone that opened with `mainnet-equivalent`
  protections reports from its cached results the same way: `UNKNOWN` without
  a checked decision and no primary lookup, whatever the profile's current
  setting. Checked recovery by the CLI or MCP requires current protection
  and verified enablement; MCP also requires a passed startup freshness check. The `On testnet`
  answers in this list describe ordinary testnet records.
- `record.status: "ambiguous"` with `record.release_code:
  "submission.accounting_expired"`: the accounting horizon has passed. The
  horizon starts with the later of the recorded execution bound and first local
  success observation. Add the longer of the admitted and stored windows,
  then retain any longer recorded accounting horizon. A queried window can
  lengthen counting only while the exposure remains open. Once every affected
  stored horizon has passed, accounting expiry removes the exposure from all
  windows; `total_budget` stays charged. The reservation has
  ended with the outcome unknown, and no failed row is written. Accounting
  expiry grants no retry of an unknown operation. Continue recovery or use an
  eligible operator clear. New operations still face retained total-budget charges.
- Unlinked untimed exposure has no accounting horizon. Checked recovery cannot prove its non-inclusion. Its window entries stay counted, on every network and whatever the endpoint reports, until checked recovery proves inclusion or the operator clears the receipt with `tx receipt clear --acknowledge --acknowledge-unbounded`. After checked inclusion, confirmed debit or fee records age out of their recorded windows.
  Classified bound signed-intent window legs keep counting through witnessed ledger expiry plus their admitted window. Longer queried windows can extend that horizon. Timelock schedules also require a terminal witness.
  Intents without an authenticated purpose or execution bound never close and count indefinitely.
- On testnet, `chain_status: "NOT_FOUND"` with `record.status: "ambiguous"` and no
  `release_code`: the endpoint can no longer answer for it at all. A
  time-bounded reservation still ends at its accounting horizon. Once its
  execution bound has passed, an eligible receipt clears with
  `stellar-agent tx receipt clear <ENVELOPE_HASH> --acknowledge`, and the
  bounded spend stays charged through the horizon. An untimed hold clears with
  `--acknowledge --acknowledge-unbounded`.
- On testnet, a validation error for the envelope at the send, such as
  `submission.tx_malformed`, records no failure. The record stays
  `pending`. The reservation keeps counting through its accounting horizon,
  or, for unlinked entries without a time bound, until the operator clears it with both
  acknowledgement flags. The wallet never sends those bytes again.
- No `record`, and a `reservation` with `operator_required: true`: the receipt
  is missing and the endpoint can no longer answer for the transaction. A
  time-bounded reservation still ends at its accounting horizon. Once its
  execution bound has passed, `tx receipt clear --acknowledge` clears the
  receipt while the endpoint still reports `NOT_FOUND` below its retention
  floor. For mainnet and protected testnet exposures, the clear requires verified
  enablement and asks the bound oracle, which can refuse it. The
  bounded spend stays charged through the horizon. An untimed hold clears
  with `--acknowledge --acknowledge-unbounded`.

Checked recovery keeps the operation record with its agreed decision.
Receipt repair projects `success` or `failed` for inclusion.
Non-inclusion projects `ambiguous` with `accounting.released_on_evidence`.
An existing `cleared_by_operator` receipt keeps that status with no ledger.
Success confirms window entries and keeps total-budget debits.
Failure retains the charged fee only in exposed `native`-bucket period-cap entries.
Other exposed value amounts, including `unlisted:native`, become zero.
Confirmed rate-limit call counts remain. Failure releases the attempt's total debits.
Non-inclusion releases window entries and the attempt's total debits.
Expired window entries stay expired, and any pending value-action row stays owed.
Spent approval stays spent; a live canonical operation can defer consumption
for a successor. Receipt projection can require a later repair.

Read `record.status` and `record.release_code`, not `record.reservation_open`.
An action the policy engine sized no value for takes no reservation at all, so
`reservation_open` is `false` for it from the start and says nothing about
whether the submission settled.

`tx receipt clear --acknowledge` reconciles before it clears. `--acknowledge`
records the operator's decision; clearing establishes no chain outcome. It
refuses with `submission.still_pending` while a sent or held transaction's time
bound is open on this host's clock. The open hold, latest accounting expiry
or exposed classic attempt supplies the bound, in that order. Each counts as
sent even if the receipt lacks the mark. For mainnet and protected testnet exposures,
the verb requires verified enablement and refuses with
`profile.protections_enablement_invalid` before any request if the record is
missing or invalid. It then asks the oracle the enablement binds. An oracle
that cannot be reached, or does not answer by
the verb's deadline, refuses with `network.rpc_unreachable`, and the message
names the cause: wait, or ask the operator to check the oracle. An oracle
that answers HTTP 401 or 403 refuses with `network.rpc_credential_refused`. An oracle
that reports another network or an unsupported protocol refuses with
`submission.not_clearable`: its answer does not count. The verb also refuses
the oracle's `SUCCESS`, and its `FAILED` for a held reservation, with
`submission.not_clearable`. A failed ledger-time read
refuses sent, timed
submissions with `network.rpc_unreachable`; other failed reconciliation reads
also refuse. An HTTP 401 or 403 answer to such a read refuses with
`network.rpc_credential_refused`, and so does one to the first transaction
lookup or to the retention check. All are operator conditions: wait, or ask the operator. An
authenticated hold without a time bound needs `--acknowledge-unbounded` as well
on every network, whatever its record says and whatever the endpoint or the
oracle reports; without it the clear refuses with
`submission.unbounded_exposure`. With it the hold's entries are marked cleared:
unlinked untimed window entries stop counting, and bound signed-intent legs stay
charged. A clear
of such a hold stopped after its accounting transition finishes on its recorded
clear row when it is run again with both flags, even after pruning. For a
`pending` or `ambiguous` record, recovered or not, the applicable endpoint,
oracle and orphan-retention checks still run first and can refuse that re-run.
A recovered record of `success` resumes its interrupted clear without
them.
For a protected exposure, a sent `pending`, `ambiguous` or `failed`
record without a time bound needs the same flag when the window records no exposure.

On either network, a successful clear also cancels a linked `sent_outcome_unknown`
operation. When an exposed classic attempt supplies a zero bound, the prompt
requires `--acknowledge-unbounded` in any operation state, whatever bound the
receipt records. Cancellation follows the receipt mark and commits an
`unknown` native release, timed at `max_time` or unconditional when untimed.
The receipt remains as `cleared_by_operator`, and the operation record remains
`cancelled` permanently without granting retry under its business id. Clearing
does not prove sequence release; checked recovery of the unknown exposure
remains available without changing the `cancelled` state or business history.
Any pending value-action row stays owed. Spent approval stays spent, and deferred
consumption stays owed. Total-budget debits remain charged.
Bounded window entries keep their accounting horizon.
Unlinked untimed window entries stop counting after the acknowledged clear.
Classified bound signed-intent window legs keep counting through witnessed ledger expiry plus their admitted window. Longer queried windows can extend that horizon. Timelock schedules also require a terminal witness.
Intents without an authenticated purpose or execution bound never close and count indefinitely.

Cancellation preflight runs before audit writer acquisition, including on
interrupted-clear resumes. A refused preflight leaves the audit log, queued
rows, receipt and window unchanged.
State-transition refusals report `submission.record_unavailable`.
Other window failures keep their submission codes.
Transition audit append failures keep `audit.append_failed`.
Cancellation reports `audit.chain_key_unavailable` for a missing or poisoned writer.
A receipt for an older attempt of a currently unknown operation fails cancellation
preflight with `submission.record_unavailable`. Cancellation requires the current attempt.
If cancellation fails after receipt clearing, rerun with the required flags.
A cleared receipt with a retained clear row resumes cancellation without
reconciliation and reports `reservation_released: false`.
The resume refuses with `submission.still_pending` while the time bound of the
operation's attempt is open; an untimed attempt needs `--acknowledge-unbounded`.
The rerun performs no second accounting release or `submission_receipt_cleared` append.
A failed window generation commit can leave an `operation_transition` row.
A retry uses a fresh `CommitId`; the uncommitted row establishes no cancellation or release.

An operator policy that lists tools explicitly must include
`stellar_transaction_status`, or a timed-out submission cannot be resolved
through the MCP server. The CLI verb is not policy-gated.

## Nonce codes (two-phase signing verbs)

A simulate step (`stellar_pay`, `stellar_create_account`, `stellar_trustline`,
`stellar_claim`) mints a single-use nonce bound to the
exact envelope, tool, and chain. The
commit step (`*_commit`) verifies it. `stellar_rule_create` mints no envelope
nonce: it parks the resolved rule definition as a pending approval, and
`stellar_rule_create_commit` requires that approval's `approval_nonce`. Nonces are single-use and TTL-bounded, and
the replay window is wiped on process restart.

| Code | Meaning | Agent action |
|---|---|---|
| `nonce.expired` | The nonce passed its expiry, its HMAC tag does not match, or a classic commit builder failed. HMAC mismatch includes changed envelope bytes or tool, or a process restart since mint. These refusals share one response. | Re-run the simulate step to obtain a fresh nonce and envelope, then commit promptly. |
| `nonce.replayed` | The nonce was already consumed. Each nonce signs exactly once. | Re-simulate for a new nonce. Do not re-send the same commit. |
| `nonce.chain_mismatch` | The `chain_id` supplied to commit differs from the profile / the nonce's chain. | Re-issue with the profile's `chain_id` for both simulate and commit. |
| `nonce.invalid_envelope` | The envelope XDR is empty or cannot be hashed. | Pass the exact `envelope_xdr` returned by the simulate step; do not modify it. |
| `nonce.ttl_exceeded` | The requested TTL exceeds the profile maximum. | Request a shorter TTL within the profile bound. |
| `nonce.ttl_too_short` | The requested TTL is below the minimum floor. | Request a longer TTL at or above the floor. |
| `nonce.key_too_short` | The keyring nonce key has fewer than 32 bytes. | Operator must repair the keyring nonce key. Not agent-recoverable. |
| `nonce.key_too_long` | The keyring nonce key decodes to more than 32 bytes. The key is exactly 32 bytes. | Operator must repair the keyring nonce key. Not agent-recoverable. |
| `nonce.input_too_long` | A length-prefixed field (`tool_name` or `chain_id`) exceeds the encoding bound. | Use a valid registered tool name and a valid CAIP-2 `chain_id`. |
| `nonce.serialise_failed` | Base64 encode/decode of the nonce failed. | Pass the nonce string exactly as returned by simulate. |
| `nonce.mint_failed` | The simulate step could not mint the single-use nonce, almost always because the profile's keyring nonce key is missing or unreadable. This fires at simulate time, before any commit, so an unpopulated keyring blocks the flow at the first write step, not at commit. | Not agent-recoverable: the operator must populate the profile's keyring nonce key. Report to the operator. |
| `tool.unknown` | The `tool_name` carried by the nonce is not in the registered catalog. | Use a registered tool name; do not hand-build nonces. |
| `nonce.unknown_error` | Forward-compatibility fallback for an unrecognized nonce error variant. | Treat as a hard failure; re-simulate. Report to the operator if it persists. |

An envelope commit checks protected bounds and compares the rebuilt envelope
before verifying the nonce. Invalid protected bounds return
`simulation.deadline_invalid`; rebuilt bytes that differ return
`simulation.divergence`. Changed bytes that pass both checks still fail the
original nonce's HMAC with `nonce.expired`, without spending that nonce.

## Simulation cross-check

The classic witness covers CLI `pay`, `claim`, sponsored `accounts create`,
`trustline`, and every sending `pool init` path. It also covers MCP
`stellar_pay_commit`, `stellar_create_account_commit`, `stellar_trustline_commit`,
and `stellar_claim_commit`. The x402 payment tools `stellar_x402_create_payment`
and `stellar_x402_authenticated_payment` are covered by a second simulation on
the oracle: before the payer signs, the oracle simulates the same unsigned
transfer, and the answers are compared. Opaque staged envelopes and the SEP-43
signing tools remain uncovered.

| Code | Meaning | Agent action |
|---|---|---|
| `simulation.divergence` | Entry or envelope disagreement. | Re-simulate; see below. |
| `simulation.deadline_invalid` | The protected envelope rebuild requires zero-minimum Time bounds with more than 30 seconds remaining and at most 120 seconds ahead. | Simulate again and commit the fresh envelope. |
| `network.witness_unavailable` | Required oracle witness unavailable. | See below. |

For a cross-check, `simulation.divergence` means the primary and oracle disagree
on a ledger entry the decision uses. The message names the entry and field.
For the x402 payment tools the entry is the `soroban simulation`, and the field
is one of `result`, `authorization count`, `credentials`, `address`, `signature`,
`invocation`, `resource fee ceiling`, `ledger skew`, or `expiration`.
A payment to a C address can also name the `soroban simulation`, with the field
`result`, `resource fee ceiling`, or `ledger skew`.
A witness refusal precedes the payer signature. Authenticated identity exchange
can already be complete. Re-simulate and retry; report persistent disagreements
to the operator. Envelope decoding and envelope rebuild also produce this code.

The x402 witness and later operational readiness check share the cumulative
30-second preparation budget (independent of `submit_timeout_seconds`). A
witness or preparation step that overruns that budget refuses before signing
with `network.protected_authorization_refused` in both
`stellar_x402_create_payment` and `stellar_x402_authenticated_payment`.

`network.witness_unavailable` means the required oracle or asset threshold is
missing, or the oracle cannot be constructed, identified, or read successfully.
Its message gives a safe reason and at most the oracle authority.
It also reports an envelope mismatch when the witness binds another envelope or
intent. The operator then builds the action again.
The operator corrects `oracle_provider_url`, `[providers.oracle]`, or
`[cross_check_thresholds]`. On protected profiles, a token threshold applies only when
the signed policy names the asset, so the operator adds the entry that the message names and signs the policy again.
`profile enable-protections --rotate` adds the entry too and also replaces the nonce of the installation.
Retry after a transient failure.

## Fee-cap codes

| Code | Meaning | Agent action |
|---|---|---|
| `fees.percentile_exceeds_cap` | Fee exceeds cap. | Follow the remedy below. |
| `validation.classic_fee_cap_required` | Protected classic fee cap missing. | Operator sets the signed cap. |
| `validation.fee_total_overflow` | The total fee of a classic transaction does not fit its fee field. | Lower the fee per operation. |
| `validation.operation_count_exceeded` | A classic transaction holds more than 100 operations. | Split it into several transactions. |
| `validation.contract_transfer_fee_exceeded` | A SEP-43 transaction's full fee, resources included, exceeds the contract transfer fee cap. On a standard profile without a signed cap, the bound is 1,000,000 stroops. This also applies to payments to a contract address. | Prepare the transaction again with a lower fee. |
| `validation.contract_transfer_fee_cap_required` | A payment to a C address on a protected profile, and the signed policy sets no total cap. | Operator sets `contract_transfer_max_fee_stroops` in the signed policy. |

## Memo codes

| Code | Meaning | Agent action |
|---|---|---|
| `validation.memo_control_character` | A text memo holds a control character (U+0000 to U+001F, U+007F to U+009F) or a Unicode format character (category Cf), line separator (U+2028), or paragraph separator (U+2029), on any network. The format characters include U+200C and U+200D. The message names the character, not the memo. | Send the memo without that character. |

`fees.percentile_exceeds_cap` means the per-operation fee exceeds the cap that
governs. The message names the source: an auto-selected
fee and percentile, an explicit fee, the profile's `classic_fee_per_op_stroops`,
the built-in default, or a presented or staged envelope's fee.
Nothing was signed or sent.

The message also names the cap that decided, with its remedy:

- The profile's `classic_max_fee_per_op_stroops`: the operator raises it in the
  profile file. A message about an envelope's fee does not name this remedy.
- The signed policy's `classic_max_fee_per_op_stroops`: the owner signs a policy
  with a higher value.
- Both, when they are equal: raise the profile's value and sign a new policy.
- The fee of the approved request, when it is below those caps: prepare the
  request again and have it approved.

Follow the remedy in the message. Accept a lower percentile, lower the explicit
fee, or pass an explicit fee within the cap. For an envelope's fee, prepare again
with a fee within the cap. If an operation record stores that envelope, first let
the record's window end, then prepare under a new `business_id`. Raising the cap or lowering `classic_fee_per_op_stroops` is an
operator decision.

`validation.classic_fee_cap_required` means a protected action lacks its required
classic fee cap. Nothing was sent. This is not agent-recoverable. On protected
profiles, write and commit checks require a signed cap even when the
profile sets one. When both exist, the smaller value governs, and a higher
profile cap warns. Protected profiles require a verified policy
before unsigned MCP preparation builds an envelope. Standard testnet uses the
stored cap if present. The resolver independently reevaluates the signed cap.
Resolver fee failures become `network.protected_authorization_refused`. Over-cap
fees retain `fees.percentile_exceeds_cap`; total overflow uses
`validation.fee_total_overflow`.

`validation.fee_total_overflow` means the per-operation fee of a classic
transaction times its operation count exceeds 4294967295 stroops. The wallet
checks every classic transaction it builds, those of `pool init` included.
Nothing was signed or sent. Lower an explicit fee. A fee from the profile is not
agent-recoverable: the operator lowers `classic_fee_per_op_stroops`. A fresh
`pool init` refusal leaves no initialization checkpoint. An existing checkpoint
remains resumable, without consuming a retry attempt.

`validation.operation_count_exceeded` means a classic transaction holds more than
100 operations, the most the network accepts. Nothing was signed or sent. The
message names the count. Split the operations into several transactions.

## Toolset codes

`stellar_toolset_invoke` routes a toolset action to a registered tool through a
four-part capability gate. Two signing tools are reachable, only through gated
capabilities: `stellar_pay_commit` (`sign-payment`) and
`stellar_rule_create_commit` (`sign-rule-create`). Each needs a first-invoke
grant. Rule creation also needs its per-action approval. A payment needs one
when the stricter of the routed and outer policy decisions requires approval.
No other signing tool is reachable through
a toolset. The routed tool's own policy gate still applies. The dispatcher is a
destructive tool. On a mainnet profile it admits only the exact `stellar_pay`
and `stellar_pay_commit` actions after setup; every other action refuses.

| Code | Meaning | Agent action |
|---|---|---|
| `toolset.first_invoke_approval_required` | On standard testnet, the first time a toolset uses a signing-adjacent capability with no matching grant, a one-time gate fires and queues an approval. | Ask the operator to approve the queued entry with `stellar-agent approve --id <nonce> --profile <name>`. Once approved, a time-boxed grant suppresses only this re-prompt. A payment still needs a per-action approval when the routed payment rule or the outer toolset rule requires approval. |
| `toolset.first_invoke_unavailable` | On a profile with mainnet protections, a toolset has no permission for this payment and cannot get one. Nothing was signed or queued. | Ask the owner whether to send this payment with `stellar_pay_commit`. That call follows the payment rules of the wallet, without the limits set for the toolset. |
| `toolset.unknown_action` | The action is not in the toolset's capability-to-tool matrix. | Call `stellar_toolset_list` to see the toolset's invocable actions; use one of those. |
| `toolset.capability_not_declared` | The toolset's manifest does not declare the capability needed to grant this action. | The toolset cannot perform this action. Report to the operator; do not retry. |
| `toolset.tool_not_allowed` | The resolved tool is excluded by the toolset's `allowed_tools` narrowing. | The toolset is configured not to use that tool. Report to the operator. |
| `toolset.not_installed` | The named toolset is not installed. | Verify the toolset name with `stellar_toolset_list`; install via the operator if missing. |
| `toolset.pin_unverifiable` | The toolset's pin record does not verify under the installation's pin key: it was edited, written under another key, or carries no authentication tag. Nothing it states is trusted. | Not agent-recoverable. Ask the operator to uninstall the toolset and install it again from its signed package, or to install it with `--force --allow-downgrade`. |
| `toolset.content_digest_mismatch` | The toolset's `TOOLSET.md` on disk differs from the digest in its pin record, or cannot be read. Through MCP this refusal is an internal error whose message starts `toolset.enforcement_error: toolset.content_digest_mismatch`. | Not agent-recoverable. Report to the operator, who reinstalls the toolset. |
| `toolset.gated_missing_envelope` | A toolset sign-payment route was called without `args.envelope_xdr`. | Run `stellar_pay` (simulate) first and pass its `envelope_xdr` into the gated invoke. |
| `toolset.args_not_object` | `args` was not a JSON object. | Pass `args` as a JSON object. |
| `toolset.args_validation` / `toolset.args_deserialise` / `toolset.gated_args_deserialise` | The toolset arguments failed validation or deserialization. | Fix the argument shape to match the routed tool's schema and retry. |
| `toolset.route_missing` / `toolset.gated_route_missing` | The toolset matrix names a tool this binary has no routing arm for. The answer is an internal error. An unknown action name answers `toolset.unknown_action` instead. | Not agent-recoverable. Report it to the operator. |
| `toolset.coordination_busy` | An install, uninstall, or grant writer holds a lock the gated call needs. Payment and rule-creation calls answer this business code. Rule-creation grant lookups share a read lock. | Retry once the install, uninstall, or grant write ends. |

## MCP server availability

| Code | Meaning | Agent action |
|---|---|---|
| `mcp.disabled_per_profile` | The active profile sets `mcp_disabled = true`, the operator kill-switch. The server refuses to start (exits 1); no tool calls are served. | The MCP surface is disabled for this profile. Ask the operator to select a profile with the MCP surface enabled, or clear the kill-switch. The `mcp-resource://profiles/<name>` resource reports `mcp_disabled`. |

Other startup failures (an unloadable profile, a duplicate tool registration,
a V1 profile without a keyring backend, a registered backend that refuses the
enrolled-owner read) also cause the process to exit 1 before serving any
request. So does `wallet.process_hardening_failed` on Linux, before the server
reads its arguments. A refused argument or an unusable profile name exits 2.
Without a keyring backend, a profile that does not select the V1 engine starts.
Its signing tools refuse at call time, and so do the previews that return a
commit nonce: `stellar_pay`, `stellar_create_account`, `stellar_trustline`, and
`stellar_claim` with `nonce.mint_failed`, and `stellar_mpp_charge_prepare`. These
are operator-side environment problems, not agent-recoverable at runtime.

## Halted-profile codes

The operator stops a profile with `stellar-agent profile halt <name>` and lifts
the stop with `stellar-agent profile resume <name>`. The CLI and the MCP server read the
profile's halt marker after applicable structural and build refusals and CLI
endpoint validation. The MCP server then checks every non-read-only descriptor.
The CLI verbs that
only record or reconcile local state (`mpp receipt record`,
`mpp settlement reconcile`, `mpp state prune`, `tx status`) stay usable for
the operator. A running MCP server applies a halt from its next call.

| Code | Meaning | Agent action |
|---|---|---|
| `profile.halted` | The operator halted the profile. The message names the halt time, the operator's reason, and the resume command. The call was refused before any call-time keyring access, signer read, policy evaluation, or network request; nothing was signed, reserved, or sent. Read-only tools, the resources, and read-only commands keep working. | Stop. Do not retry, do not switch to another profile, and never run `profile resume` yourself. Report the message to the operator; the halt stays until the operator lifts it. |
| `profile.halt_unreadable` | The data root cannot be resolved, or a halt marker exists but cannot be read: a directory, a link or a special file at its path, a file without read permission, or malformed or oversized content. The stop fails closed, so the same actions refuse as under `profile.halted`. | Stop and report the message to the operator. Restore data-directory resolution if it failed. `stellar-agent profile resume <name>` refuses an unreadable marker too, so the operator repairs the file or removes a directory by hand. `stellar-agent profile halt <name>` replaces a link, a special file, or a damaged file, and `profile resume` then lifts the halt. |
| `profile.protected_writes_unavailable` | This action is unsupported on protected testnet. | Stop and report the message to the operator. Do not retry under another profile. |
| `validation.reason_invalid` | `profile halt --reason` holds more than 128 characters or a control character. Nothing changed. A blank reason reports `validation.reason_empty`. | Operator-side: shorten the reason or drop the control character. |
| `io.halt_marker` | `profile halt` could not write the marker, and the profile's halt state is what it was before the command. Or `profile resume` recorded its `profile_resumed` row and could not remove the marker, and the profile stays halted. | Operator-side: check the permissions of the data directory's `profiles` folder, then run the command again. |

## Keyring codes

| Code | Meaning | Agent action |
|---|---|---|
| `keyring.error` | A platform keyring read failed while loading the nonce key or an HMAC key on a two-phase verb. | Often the active profile names a keyring entry that holds no secret yet (the first-run testnet fallback profile uses placeholder coordinates). Only read-only tools that never touch the keyring still work: the simulate step already fails at nonce mint (`nonce.mint_failed`) when the nonce key is missing, so the flow stops there, before any commit. The operator must populate the keyring entry. Report to the operator. |
| `auth.keyring_interactive_session_required` | Windows Credential Manager requires an interactive logon session; the process is running non-interactively (service, SSH, scheduled task). | Not retryable in-place. The operator must either run from an interactive desktop session or opt into the headless keyring store (`STELLAR_AGENT_KEYRING_BACKEND=headless-dpapi` or `headless-env`, see [profiles-and-keys.md](profiles-and-keys.md)). Report to the operator. |
| `auth.keyring_platform_error` | A credential store operation failed. The message names the operation, the store, and the cause, such as `credential store operation failed` or `credential store access denied`, and never a secret or a keyring coordinate. When `profile rotate-audit-key` refuses at the anchor write it owes, the message also says that the audit key was not rotated and names the command to rerun. | Not agent-recoverable. Report the message. The operator resolves the cause it names (for an access failure, by restoring access to the named store, or by the remedy the message carries), then reruns the command. |
| `auth.keyring_config_invalid` | The headless keyring store cannot be set up from the environment. `STELLAR_AGENT_KEYRING_BACKEND` names an unknown backend, or `STELLAR_AGENT_HEADLESS_KEYRING_KEY` is missing or malformed: base64 padding, the standard alphabet, or not 32 bytes. The backend may also be unsupported on the platform, or the state directory undeterminable. The message names the cause, never the key. | Not agent-recoverable. Report the message; the operator fixes the environment variable, for example by encoding the key as URL-safe base64 without padding (43 characters). |
| `io.audit_writer_setup` | A smart-account verb could not load its profile file: the file is missing, unreadable, malformed, or of an unsupported schema version. A name mismatch, a non-overlayable field, the mainnet rules, the endpoint rule, and a `protections` setting or `version` that does not fit the chain keep their own codes. | Not agent-recoverable. Report the message; the operator corrects the profile file. An audit directory that cannot be created, or a writer lock another process holds, reports `audit.chain_key_unavailable` with the `audit.io_error` or `audit.writer_locked` detail instead. |

The enrolled-signer loader reports `auth.enrolled_identity_unusable`
(`missing`) when the **signer** identity record is absent. After the record
passes validation, a missing or empty signer keyring entry on a single-shot
SEP-43 sign tool surfaces as `sep43.wallet_unlock_failed` under the standard
envelope, not a `keyring.*` code. At the auth layer a missing seed maps to
`auth.keyring_not_found`. In every case the operator must enroll the secret for
the active profile. A missing RPC credential entry reports `auth.keyring_not_found`,
and the message names no keyring coordinate. The operator stores the credential
with `stellar-agent profile enroll-rpc-credential --profile <name> --role <role>`.

Keyring failures on the attestation key during a commit do not surface as a
keyring code: they are folded into the uniform `policy.approval_required` so the
approval path cannot be probed. Recovery is the same as for any
`policy.approval_required`. `stellar_mpp_charge_commit` answers
`mpp.approval_invalid` instead. A toolset call answers `policy.approval_required`
with a text that names the key: the operator unlocks the keyring, or creates a
missing key with `stellar-agent profile rotate-attestation-key`.

## Audit verification codes

`audit verify` emits the verifier's code and diagnostic text.
A missing log has a remediation message.
Profile and ownership pre-checks carry their own codes.
The recovery runbook that the rows below name is
[audit-log-recovery.md](https://github.com/Soneso/stellar-agent-wallet/blob/main/docs/maintainers/audit-log-recovery.md).

| Code | Meaning | Agent action |
|---|---|---|
| `audit.chain_broken` | An entry hash or link fails verification. | Stop using the log as verified evidence. Report the diagnostic so the operator can investigate the chain. |
| `audit.rotation_gap` | A file in the rotation chain is missing, its handoff is invalid, or an entry follows the last handoff in an archive. | Report the gap. Have the operator investigate the handoff and recover and verify the complete rotation set. |
| `audit.hmac_mismatch` | A chain-root HMAC fails verification with the supplied key. | Report the mismatch. Have the operator investigate the key and log provenance. |
| `audit.hmac_sidecar_missing` | HMAC verification requires a missing sidecar. | Report the missing sidecar. Have the operator recover it from a trusted source. |
| `audit.entry_tag_invalid` | With `--profile`, an entry past the log's entry-tag boundary carries no valid entry tag (`missing` or `mismatch` at the named line): it was not written by a writer holding the profile's audit key. | Stop using the log as verified evidence past that line. Report it; the operator inspects the entries and follows the unauthenticated-tail recovery in the audit-log recovery runbook. |
| `audit.parse_error` | A log line is no row the wallet writes: its JSON or timestamp is malformed, or whitespace surrounds its JSON. | Report the line and diagnostic. Have the operator inspect the malformed entry before trusting the log. |
| `audit.signer_set_canonical_body` | A signer-set audit entry violates canonical-body invariants. | Report the diagnostic. Have the operator investigate the malformed signer-set evidence. |
| `audit.partial_rotation` | The audit files show an incomplete rotation. | Stop and report the recovery hint. Have the operator follow the audit recovery runbook. |
| `audit.tip_anchor_mismatch` | The log does not contain the chain tip recorded in the keyring anchor. | Follow the `audit.tip_anchor_mismatch` action in the [Audit-key code table](#audit-key-code). |
| `audit.tip_anchor_missing` | No anchor is stored for the profile's log, but a recorded audit binding, a chain-root sidecar, or an `audit_tip_anchored` row shows one was written. The message says `anchor: missing`. | Follow the `audit.tip_anchor_missing` action in the [Audit-key code table](#audit-key-code). |
| `audit.carrier_replaced` | An audit lock file is not the one the keyring records for the log: it was renamed, replaced, restored, or the audit directory moved. When the detail says the outbox generation changed while a holder waited, a carrier binding ran meanwhile. | Not agent-recoverable. The operator stops every wallet process and runs `stellar-agent audit bind-carriers --profile <NAME>`. A generation change needs only a retry of the refused call. |
| `audit.carriers_unbound` | The log has keyed history but no carrier record, so its lock files cannot be checked. | Not agent-recoverable. The operator stops every wallet process and runs `stellar-agent audit bind-carriers --profile <NAME>` once. |
| `audit.carrier_identity_unavailable` | The platform reports no identity for a held audit lock file. | Not agent-recoverable. The operator moves the audit directory to a supported filesystem and platform, then runs `stellar-agent audit bind-carriers --profile <NAME>`. |
| `audit.carriers_busy` | An audit verb, such as `audit bind-carriers` or a recovery verb, could not take all three audit lock files with one try-lock each: a wallet process holds one. A value verb whose first keyed open meets the same condition refuses with `audit.chain_key_unavailable`, with `audit.carriers_busy` at the head of the detail. | Not agent-recoverable. The operator stops every wallet process and reruns the verb. |
| `audit.carrier_binding_incomplete` | An `audit bind-carriers` run stopped before it installed the new outbox generation; every other open refuses until it finishes. | Not agent-recoverable. The operator stops every wallet process and reruns `stellar-agent audit bind-carriers --profile <NAME>`. |
| `audit.outbox_rows_missing`, `audit.outbox_busy` | Profile verification finds a missing or changed committed queue prefix, or cannot take the outbox lock. | Follow the corresponding action in the [Audit-key code table](#audit-key-code). |
| `audit.outbox_unusable`, `audit.outbox_evidence_unusable` | Profile verification authenticates tagged rows, owner state, and both evidence files under the stored key. A queued row or the evidence files do not authenticate. | Report it. The operator follows the recovery runbook. |
| `audit.too_many_rotated_files`, `audit.non_regular_file_log_path`, `audit.path_contract`, `audit.log_not_found`, `audit.io_error` | Verification cannot accept or read the requested path or file set. | Report the diagnostic. Have the operator check the log path, file type, archive count, existence, and access before retrying. |

## Approval codes

The table covers failures from `approve`, `approve revoke`, `approve gc`, `approve list`, `approve serve`, and the shared attestation API.
CLI envelopes carry `error.code` and a plain diagnostic message.
Authentication, validation, and audit failures on these paths carry their own codes.
The MCP server's direct JSON-RPC approval errors use their message form.
`approve operator` codes are outside this list.

These outcomes carry `approval.*`, `approve.*`, and audit outbox codes:

| Code | Meaning | Agent action |
|---|---|---|
| `approval.expired` | The pending approval's lifetime has ended. | Request a fresh simulation and ask the operator to review the new approval. |
| `approval.unknown` | `approve status` or MCP `stellar_approval_status` holds no entry for the nonce, or the entry was collected. `approve --id` and `approve revoke` report the same case as `approval.not_found`. | Check the profile and nonce. Request a fresh simulation if the approval is gone. |
| `approval.not_found` | The selected store has no pending entry for the nonce. Public testnet preparation opens no durable approval record, so its nonce is unavailable to `approve revoke`. The storage library can retain protected-testnet records independently. On a CLI mainnet value verb after the passkey ceremony, no durable approval record names the consent: `no durable approval record and inbox entry name this nonce`. | Check the profile and nonce. Request a new approval if the entry is unavailable. For the CLI case, run the verb again with a new `--business-id` for a fresh approval. |
| `approval.revoked` | The durable approval was revoked: `this approval has been revoked`. A CLI mainnet value verb refuses after the passkey ceremony and exits 1 before signing. | Stop the requested action. Proceed only after fresh operator consent under a new `--business-id`. |
| `approval.denied` | The operator declines the CLI prompt or closes its input. | Stop the requested action. Proceed only after fresh operator consent. |
| `approval.user_mismatch` | The approving identity is not authorized for the pending entry. | Have the authorized operator approve through the trusted local or enrolled remote surface. |
| `approval.already_attested` | Consent is already recorded for this entry. | Use the recorded consent for the pending action. |
| `approval.attestation_invalid` | The attestation does not prove the approval record. It does not verify, it covers another subject, or its version does not cover the approval's kind and lifetime. | Report it. The operator approves the request again. An MCP commit reports this state as `policy.approval_required`. |
| `approval.consent_undelivered` | Exact Delivered evidence is missing for this approval's queued row. | Preserve the grant and evidence; repair delivery, then retry the existing grant within its lifetime. |
| `approval.evidence_capacity` | All 4,096 evidence slots are occupied. | Retry after an existing approval ends; capacity refusal evicts no live grant. |
| `audit.outbox_evidence_unusable` | The authenticated evidence image cannot be selected or used. | Preserve both images and keyring state; repair the named condition, then retry the existing grant. |
| `audit.outbox_queued` | Consent succeeded and its audit row is queued. | Exit status is zero; consumers establish delivery before use when the kind enforces it. |
| `approval.rejected` | The operator refused this approval. | Stop the requested action. |
| `approval.consumed` | This approval has already been used. On a CLI mainnet value verb after the passkey ceremony, a submission receipt names the approval and its attempt is no checked non-inclusion of the admitted canonical operation (`this approval was already spent on a submission`), or its durable record belongs to another operation (`this approval belongs to another operation`). The verb exits 1 before signing. | Request a new simulation before seeking another approval. For the CLI case, check the earlier submission's status when a receipt names the approval; for another operation, run the verb again with a new `--business-id`. |
| `approval.operator_credential_revoked` | The remote operator credential that approved the entry is missing from the profile's `allowed_credentials` list or from the operator-credential store, so its approvals do not count. | Stop. Ask the operator to approve the action again through a surface they still authorize. |
| `approval.remote_authorization_unavailable` | The profile's remote-approval authorization or the operator-credential store cannot be read, or the profile does not enable remote approval for that chain and relying-party ID. A remote approval cannot be honored while this holds. | Report the code. Have the operator repair the profile or the credential store, then request fresh consent. |
| `approval.spent_record_unavailable` | The protected spent record is shared by rule approvals, standard testnet x402, and SEP-43 sign-only. Its cap is 16 markers. An x402 or SEP-43 spend needs one free marker and a rule approval needs two. An unreadable, unwritable or malformed record, or one without those free markers, refuses before releasing a signature or installing a rule. A matching protected nonce marker reports `policy.approval_consumed` on both rule-commit routes and toolset invoke, even while another commit holds the spent-record or pending-store lock. Without that evidence, an unavailable lock reports `approval.spent_record_unavailable`. | Restore keyring access, or wait for capacity to become available. Preserve live markers. |
| `approval.entry_inconsistent` | The legacy pending payment, claim, or trustline request's stored digest is not the digest of its stored envelope, or its envelope does not decode; or a rule proposal's stored digest is not the digest of what it shows; or an x402 payment's invocation is not a token transfer; or the pending MPP charge shows terms that do not match what it would authorize, or holds no binding digests. No surface approves it. | Stop. Report it: the approval store was changed outside the wallet, or the rule proposal holds a digest of another version. Request a fresh simulation for the intended action. |
| `approve.credential_enroll_code_exhausted` | A signed-origin credential enrollment receives five wrong enrollment codes, then a sixth attempt. No policy credential is exported. | Have the operator restart `approve credential enroll --origin-from` for a new code and type it carefully on the page. |
| `approve.credential_enroll_origin_missing` | The unsigned policy body passed to `approve credential enroll --origin-from` lacks `approval_origin` and `approval_cert_spki_sha256`. | Have the operator add both keys to the bootstrap body, or enroll locally without `--origin-from`. |
| `approval.clock_error`, `approval.sha256_hex_error`, `approval.key_decode_failed`, `approval.key_length_error`, `approval.binding_mismatch`, `approval.grant_persist`, `approval.wrong_kind`, `approval.record_failed`, `approval.uid_unavailable`, `approval.store_dir_error`, `approval.permission_denied`, `approval.invalid_nonce_length`, `approval.writer_locked`, `approval.store_open_failed`, `approval.gc_failed` | Approval validation, attestation, storage, or expired-entry collection refuses. | Report the code and diagnostic. Have the operator resolve the approval state, key, identity, clock, or store condition before requesting fresh consent. |

A localhost ceremony binds `127.0.0.1` and `[::1]` on one port and does not
start when either address cannot be held. It keeps its own refusal code:
`approval.presence_unavailable` for mainnet consent,
`approve.credential_enroll_unavailable` for approval credential enrollment,
`internal.unexpected_state` with `approve.serve_bind` in the message for the
mainnet inbox, `internal.unexpected_state` with
`approve.operator_enroll_interactive_start_failed` in the message for
operator enrollment, and `credentials.bridge_start_failed` for passkey
registration. The last three messages describe the pair refusal: a held
fixed `--port` names the family and the port, a missing loopback family
names the family and the error kind, and an exhausted search for a free
port reports the attempt count. Free the port on both families, or run the
ceremony on a host with IPv6 loopback.

## Audit-key code

The recovery runbook that the rows below name is
[audit-log-recovery.md](https://github.com/Soneso/stellar-agent-wallet/blob/main/docs/maintainers/audit-log-recovery.md).

| Code | Meaning | Agent action |
|---|---|---|
| `audit.tip_anchor_mismatch` | Acquiring the audit writer proved that the profile's audit log does not contain the chain tip its keyring-held anchor names. The log was restored from an older copy, truncated, or substituted, or it was replaced, truncated or overwritten while a long-lived process held the original open. The chain walk alone does not catch this: it verifies a prefix, which an older copy satisfies. A log that moved FORWARD past its anchor is not this code before the log's `audit_entry_tags_started` row; that case is absorbed once and counted in that row. Past that row, a forward move whose entries lack valid entry tags is this code with reason `unauthenticated_tail`. The message says which of the shapes it was. When a row was refused mid-flight the anchor ends up one entry ahead of an otherwise clean log, which is a row the wallet owed and did not write. The MPP verbs answer with this code too, in place of `mpp.state_unavailable`. | Not agent-recoverable, and do NOT retry: the refusal is stable until an operator acts. Report it. The operator must establish why the log changed, then run `stellar-agent audit reanchor --profile <name> --acknowledge-rollback`, adding `--acknowledge-unauthenticated-tail` for reason `unauthenticated_tail` (stopping the MCP server first if it holds that profile's audit writer). |
| `audit.tip_anchor_missing` | Acquiring the audit writer found no tip anchor in the keyring for a log that shows it was anchored: the audit binding is recorded, the active file has a chain-root sidecar, or the log holds an `audit_tip_anchored` row. The refusal names which. The anchor entry was deleted, or a crash fell between a file's first keyed entry and its first anchor write. Adopting the log as found would accept a truncation without a trace, so nothing is written. The MPP verbs answer with this code too. | Not agent-recoverable, and do NOT retry. Report it. The operator establishes why the anchor is gone, then runs `stellar-agent audit reanchor --profile <name> --acknowledge-rollback` (stopping the MCP server first if it holds that profile's audit writer). |
| `audit.writer_locked` | This detail sub-code means another process holds the writer's exclusive lock. `profile rotate-audit-key`, `approve serve` at startup, and non-draining `approve --id` report `audit.chain_key_unavailable`. Beside a process that drains the outbox, such as a running MCP server, `approve --id` queues its consent row instead, an `approve serve` inbox queues its approval, rejection, and revocation rows, and `approve revoke` queues its revocation row. | Not agent-recoverable. The operator must stop the process that holds the writer, run the verb, and start that process again. For value verbs, match `audit.chain_key_unavailable` and the `audit.writer_locked` detail. See the [audit-key code section](#audit-key-code). |
| `audit.outbox_busy` | The audit outbox lock stayed held for its 2 s wait: another process was appending to or draining the outbox. `approve --id` refuses with it and persists nothing; a drain refuses the acquisition it runs in. | Retry once. If it persists, report it; the operator follows the recovery runbook. |
| `audit.outbox_unusable` | A queued line of the audit outbox does not parse, does not authenticate, sits out of place, or holds a row that is not an operator row (`approval_attested`, `approval_attested_remote`, `approval_rejected`, `approval_rejected_remote`, `approval_revoked`, `profile_halted`, `profile_resumed`), or the outbox is not a regular file or is over the read limit, so every drain, and every keyed acquisition, refuses. The message names the line and the reason. The outbox is left unchanged. | Not agent-recoverable. Report it; the operator inspects the outbox, moves it aside, and acknowledges the loss per the recovery runbook. |
| `x402.transmit_gate_refused` | The x402 transmit gate refused, so the signed authorization was never sent. The x402 tools answer the gate's own `audit.*` code instead; this code reaches a caller only from a gate that keeps no reason of its own. | Report it. Do not retry blindly. |
| `audit.rotation_bridge_unusable` (detail sub-code under `audit.chain_key_unavailable`, or `internal.unexpected_state` from the audit verbs) | Opening the audit log needs the rotation-handoff entry from the newest archive to seed the active file's chain, and that archive's last entry is not a handoff naming it: the archive was truncated, its last line was changed, or a foreign file sits in the audit directory under a rotated-sibling name. | Not agent-recoverable. Report it; the operator inspects the audit directory per the recovery runbook. |
| `audit.log_binding_changed` | The profile names an audit log path or audit key other than the binding recorded for it in the keyring, or the recorded binding cannot be parsed. Every keyed audit writer refuses before the audit key loads. Value-moving verbs and tools, on the zero-config profile too, exit with this code before signing, as do the read-only smart-account verbs, `approve --id <nonce>`, `approve serve`, `audit verify --profile`, `credentials add-passkey` (before its ceremony), `profile rotate-audit-key`, and `profile reset-window-state`. The other `profile` enroll and rotate verbs skip their audit row and continue. Nothing is created at the path the profile names. `profile reset-mpp-state` and the one-time adoption of version 1 MPP state report it as `mpp.state_unavailable`. The MPP verbs that write an audit row before returning keep this code. | Not agent-recoverable, and do NOT retry. Report it. The operator must establish who changed the profile and why, then run `stellar-agent audit reanchor --profile <name> --acknowledge-binding-change`, adding `--acknowledge-rollback` when the command says so. The zero-config profile has no profile file, and `audit reanchor` loads only a profile file: restore the `default.toml` that recorded the binding, or write one that names the log, then run the reanchor. |
| `validation.policy_pin_coordinate`, `validation.installation_key_coordinate` | A keyring coordinate in the profile file names a policy pin (an account or service part between dots that ends in `-policy-pin`, except the last part of the service) or the reserved service `stellar-agent-toolsets`. A service that starts with `stellar-agent-` counts as one part. The message names the profile field. The wallet neither reads nor writes a key there. | Not agent-recoverable. Report it. The operator points the field at its own coordinate and creates the key there with its rotate or enroll command. |
| `validation.key_matches_owner_public_key` | A symmetric key (attestation, audit chain, nonce, policy window state, MPP state, or counterparty cache) is the profile's owner public key. Or the keyring coordinate of such a key, of the signer, or of the pool master names an owner key: an account or service part between dots starts with `stellar-agent-owner-`, in any letter case. The message names the profile field, never key material. `audit verify`, `pool init`, `accounts deploy-c`, the counterparty commands, the MCP nonce check, `profile init`, `profile enroll-signer`, and the `profile` rotate verbs report this code. The MCP approval gate answers `policy.approval_required` and logs this code at `warn`. The value verbs report it under `audit.chain_key_unavailable`, and the MPP state store under `mpp.state_unavailable`. A policy window key refusal arrives inside the caller's code, for example `trustline.policy_engine_unavailable`. | Not agent-recoverable. Report it. The operator points the field at its own coordinate in the profile file and creates the key there with its rotate or enroll command. A profile name with such a part puts every key of the profile there; the operator creates a profile under another name. |
| `validation.acknowledgement_required` | `audit reanchor` was run without an acknowledgement flag it needs: `--acknowledge-rollback` for a rolled-back log, `--acknowledge-binding-change` for a changed audit binding, `--acknowledge-unauthenticated-tail` for entries past the last authenticated entry, or a combination. The message names the missing flag. It changed nothing. | Not an agent action at all. Accepting a rolled-back audit log or a changed binding is an operator judgment. |
| `audit.outbox_rows_missing` | Committed queued operator rows are missing, changed, or reordered, or a complete line sits past the commitment. Keyed acquisition and queued operator rows refuse. | Report it. The operator inspects the queue and runs `audit acknowledge-outbox-loss --profile <NAME> --reason <TEXT>`, then approves affected actions again. |
| `audit.outbox_full` | The audit outbox holds its 64 queued rows. Nothing was queued. | Retry after the process that holds the audit log drains the outbox. |
| `audit.outbox_row_too_large` | The queued row would exceed 1 MiB in the audit log. Nothing was queued. | Not agent-recoverable. Report it. |
| `internal.unexpected_state` (`audit.key_replaced`) | The writer loaded an audit key that a rotation replaced. No row was written. | Retry the command, which loads the stored key. |
| `internal.unexpected_state` (`audit.resign_incomplete`) | `profile rotate-audit-key` or `profile init` wrote a new audit key, and then the read back of that key or a chain-root re-sign failed. The message names the step. | Report it. The operator reruns `profile rotate-audit-key`. |
| `audit.outbox_loss_not_found` | No committed outbox loss remains to acknowledge. | No acknowledgement is written. Inspect the current condition; do not discard queued rows. |
| `audit.chain_key_unavailable` (detail begins `audit.chain_key_unavailable` and ends `only a writer holding the profile's audit key appends to this log`) | A writer without the profile's audit key refused a log under entry tags: tags in force, or a row in the active file that carries an entry tag. A writer without the key and without the anchor store also refuses a log with a chain-root sidecar or an anchoring row. Read-only verbs whose audit key does not load, and `profile rotate-audit-key` with the key entry removed, answer this way. | Not agent-recoverable. Report it; the operator restores access to the profile's audit key. Do not mint a new one over a log under entry tags. |
| `audit.chain_key_unavailable` (detail begins `audit.writer_locked`, `audit.rotation_bridge_unusable`, `audit.history_unverified`, `audit.chain_broken`, `audit.tip_anchor_unavailable`, `audit.io_error`, `audit.parse_error`, `audit.partial_rotation`, `audit.outbox_unusable`, `audit.outbox_rows_missing`, `audit.outbox_busy`, `audit.key_replaced`, an `audit.carrier_*` or `audit.carriers_*` code, `audit.row_too_large`, or `audit.path_contract`) | The pre-flight refused on a condition about the audit LOG rather than about the chain-root key. The message names the condition; the sub-code at the head of the detail is what to match on. | Not agent-recoverable. Report the detail; the operator follows the recovery runbook section for that sub-code. For `audit.history_unverified`, section 11 covers investigation and recovery. An archive without a root tag requires a history check before `profile rotate-audit-key` re-signs it. |
| `audit.chain_key_unavailable` | A verb that writes audit rows proved the profile's audit chain-root key is NOT acquirable, before touching a signer or submitting anything. This covers the value-moving signing verbs (`pay`, `claim`, `accounts create` sponsored mode, `trustline`, `trade`, `vault`, and their MCP equivalents, plus CLI `pool init`), the x402 payment tools, `stellar_sep43_sign_and_submit_transaction`, and `stellar_mpp_charge_commit`. It also covers the smart-account signing verbs and `smart-account rules verify-pins`, `signers list`, and `signers refresh`, which load no signer and refuse before any RPC. `profile init` creates the key; a migrated profile has none until the operator creates it. Persisted profiles require the audit writer. With no named profile or `default.toml`, `pay`, `claim`, and `accounts create` use a synthesized testnet profile that attempts keyed acquisition and tolerates an unavailable key or writer. A changed audit binding still refuses with `audit.log_binding_changed`. A profile named through `--profile` or `STELLAR_AGENT_PROFILE` whose file does not exist is refused with `profile.load_failed` instead. `stellar_sep43_sign_transaction`, `stellar_sep43_sign_auth_entry`, `stellar_sep43_sign_message`, and `stellar_sep53_sign_message` run the same pre-flight. | Not agent-recoverable. Report it. For a profile with no audit key, the operator runs `stellar-agent profile rotate-audit-key <name>`, then retries. That first mint applies only to a log without entry tags. A stored key that cannot be read or decoded is refused by that command too: the operator investigates, and if the stored audit key is corrupt, restores it from a copy of that keyring entry. A log under entry tags without a copy of its key takes no new key in place; the operator follows the recovery runbook, which moves the log aside as evidence first. Do not mint a new key over a log under entry tags. |

This is distinct from `io.audit_writer_setup` above, which reports a smart-account
verb whose profile cannot be resolved for its audit writer. An audit directory
that cannot be created, or a writer lock another process holds, reports
`audit.chain_key_unavailable` with the `audit.io_error` or `audit.writer_locked`
detail.

For `audit.tip_anchor_unavailable`, restore keyring access and retry. Keyed
appends retry once immediately and keep an owed repair after two failures.
The audit verbs `profile rotate-audit-key`, `audit reanchor`,
`audit bind-carriers`, `audit acknowledge-outbox-loss`, and `audit verify`
report a keyring refusal on this state under the keyring's `auth.*` code, such
as `auth.keyring_platform_error`. Any other store failure keeps this sub-code.
On those verbs this sub-code means a value the keyring holds for the log, the
anchor or a companion entry, is unusable, not that the keyring is unreachable.
Report it to the operator.
The window reset and x402 gate refuse while repair fails. A submission recorded
through the pending row reports `submission.record_unavailable` with this
sub-code. A rotation-spanning outage can require `audit reanchor` after restart.

## Profile-selection code

| Code | Meaning | Agent action |
|---|---|---|
| `validation.provider_attestation_invalid` | A provider record is missing, malformed, or disagrees with its endpoint or independence assertion. A credential reference or placement is malformed, names a wallet key's keyring entry, or meets an insecure endpoint, a URL with userinfo, or a repeated query parameter. A protected profile's secondary or oracle record names the primary's operator. | Correct the named field in the profile file. Protected profiles require a record for each configured secondary or oracle URL, and a `[providers.primary]` record. |
| `network.rpc_divergence` | The RPC endpoints disagree on a SEP-29 memo flag or a smart-account rule. | Re-simulate; report if persistent. |
| `validation.address_invalid` | `{field} is not a valid Stellar account address (expected a G... or M... strkey)`. The message names the argument or check. | Correct the named argument. |
| `validation.asset_invalid` | `{field} is not a valid asset descriptor`. The message names the argument or check. | Supply a supported asset descriptor. |
| `validation.profile_not_found` | ``the requested profile was not found in the wallet configuration; `stellar-agent profile list` shows the profiles``. | List profiles and select the intended one. |
| `profile.load_failed` | `the requested profile failed to load: ...`. A syntax error says `the profile file is not valid TOML: line N, column N`. A schema error says `the profile document is not valid: ...` and names a safe key path when available. The profile the operator names through `--profile` or `STELLAR_AGENT_PROFILE` cannot load. Most often no such file exists. On the value-moving verbs (`pay`, `claim`, `accounts create`, `accounts deploy-c`, `trade`, `vault`, and the four `smart-account deploy-*` commands; `trustline` uses `trustline.profile_load_failed`) a malformed TOML or an unsupported schema version produces this same code with a different cause in the message. Every other command reports those two as `validation.config_invalid` and an absent file as `validation.profile_not_found`; the smart-account verbs report both, and an absent file, as `io.audit_writer_setup`. Do not treat this code as the only shape a load failure takes. On every command, a mainnet profile without `rpc_url` reports `validation.mainnet_rpc_url_required`, and an endpoint URL that breaks the endpoint rule reports `validation.config_invalid`. So do a mainnet file with `protections = "standard"` and a `version` that does not fit the chain and `protections` setting. An invalid provider attestation reports `validation.provider_attestation_invalid`. `pay`, `claim`, and `accounts create` substitute the in-memory zero-config profile ONLY when no name was given at all. So a named profile is never silently replaced by it, including `--profile default` on a host with no `default.toml`. | Not agent-recoverable by retry. Report the selected profile and the safe diagnostic to the operator. Either it is a typo (or a stale `STELLAR_AGENT_PROFILE`) and the correct name should be used. Or the profile has not been created yet and the operator must run `stellar-agent profile init --profile <name>`. Do not re-run without a name to make the error go away. That silently switches which policy engine governs the call. |
| `profile.busy` | `another command is changing this profile; run the command again`. The command did not write its change to the profile file. A checkpoint that `pool init` stored before stays. | Run the command again. After `pool init` has stored a checkpoint, the message names `pool init --resume`; run that command. |
| `io.profile_save` | `profile init`, `profile enroll-signer`, `profile enroll-rpc-credential`, `profile migrate`, or `pool init` could not save the profile file, or `profile init` or `profile migrate` could not determine the profile directory. The message names the operation and the kind of the I/O error. The new file can already be in place. | Operator-side: check the permissions and the free space of the data directory's `profiles` folder, then run the command again. When the message names the lock file, check what stands at `profiles/<name>.profile.lock`, move it away if it is no regular file, and run the command again. For `pool init`, run the command in `error.details.resume_with` when the refusal holds one. |
| `profile.signer_already_pinned` | `the profile already names another signer`. Another command pinned a different address during the enrollment. | Report it to the operator, who checks `mcp_signer_default.account` in the profile file. |
| `validation.profile_state_name_taken` | The new profile name would use the audit log and spending window of another profile, as `a.b` and `a_b` do. | Report it to the operator, who chooses another `--profile` name. |
| `profile.non_overlayable_field` | A profile field was supplied outside the file (an environment variable, an overlay, or a command-line flag) that its class does not allow there, including a value equal to the file's. Overlays may set `submit_timeout_seconds` on every chain; `rpc_url`, `secondary_rpc_url`, `oracle_provider_url`, `mcp_signer_default`, the threshold, fee, and scan-bound keys on standard testnet profiles only; and `mcp_disabled` only to `true`. Every other key (`chain_id`, `protections`, keyring coordinates, and `audit_log_path` included) comes from the file only. The two message-signing tools refuse an `mcp_signer_default` overlay on testnet too. The message names the field. | Not agent-recoverable by retry. Drop the flag or input that supplies the field; the value comes from the profile file only. Report an environment variable or overlay to the operator. |
| `profile.network_flag_mismatch` | `--network` names a chain other than the loaded profile's. The flag asserts the chain and never selects one. | Remove `--network`, or select a profile on that chain with `--profile <name>`. |
| `auth.enrolled_signer_unpinned` | The protected profile's `mcp_signer_default.account` is the placeholder or malformed, so the profile has no enrolled signer identity. | Not agent-recoverable. Report it to the operator, who corrects a malformed `mcp_signer_default.account` and runs `stellar-agent profile enroll-signer --profile <name>`. |
| `auth.enrolled_signer_mismatch` | The resolved signer's key differs from the protected profile's enrolled identity. | Do not retry with another key. Use the enrolled seed, Ledger account, or keyring entry, and report both keys in the message to the operator. |
| `profile.protected_requires_explicit_profile` | The environment or the default source selected a mainnet profile or a protected testnet profile. | Pass `--profile <name>`. For a protected `default.toml`, pass `--profile default`; keep the filename because its identity binds the keyring entries. |
| `profile.key_scope_conflict` | A profile shares a wallet or derived entry with a sibling, two of its fields collide, an overlay names another scope, its owner account is not `default`, or a protected profile's `policy_window_state_key_id` is not its default entry. An unreadable selected document or profiles directory also triggers it. Protected profiles (mainnet and protected testnet) refuse; standard testnet warns. Unreadable siblings only warn. The two message-signing tools refuse a signer-scope conflict, an unreadable sibling, a sibling with an invalid `protections` value, or a signer matching a protected sibling on every chain. Backups in the profiles directory count as siblings. | Do not retry under another name. Give this profile its own entry when it claims another profile's coordinate; correct the sibling file when it claims this profile's canonical entry. Read the offending field with `profile show`. Moving an enrolled reference orphans the stored key; enroll or rotate at its replacement. |
| `profile.name_mismatch` | The profile FILE that was loaded belongs to a different profile: its `policy_owner_key_id.service` names another profile, or carries no `stellar-agent-owner-` prefix at all. The CLI and the MCP server refuse it: the MCP server at startup, the CLI at every command that loads a profile. The refusal applies because the signed policy file and the owner-key keyring entry resolve through the name the FILE carries. The approval store, audit log, and policy-window state key on the name that was ASKED for. Almost always a copied or renamed `<name>.toml`. Distinct from `validation.config_invalid`, which covers malformed TOML, an unsupported schema version, or an out-of-range field. MCP startup refuses an invalid profile path component as usage text with exit `2`, before structured logging. None of these conditions is covered by this code. Here the file parses and the name is valid; it simply belongs to another profile. | Not agent-recoverable by retry, and do NOT retry under a different profile name. Report the message to the operator: it names the offending field and the recovery, without either profile name or the stored value. Recovery is `stellar-agent profile init --profile <name>` for a genuinely new profile, or correcting `policy_owner_key_id.service` to `stellar-agent-owner-<name>`. `stellar-agent profile show <name>` still displays the file so the field can be read. |

## x402 codes

`stellar_x402_create_payment` and `stellar_x402_authenticated_payment` return the first five codes while validating the payment requirement, before the spending window is touched. Nothing is signed or sent. The x402 flow is described in [protocols.md](protocols.md).

| Code | Meaning | Agent action |
|---|---|---|
| `x402.unsupported_network` | The requirement's `network` is neither `stellar:testnet` nor `stellar:pubnet`. | Do not pay with this requirement. Pick another `accepts[]` element with a supported network, or report the requirement to the operator. |
| `x402.network_passphrase_mismatch` | The requirement's network is not the active profile's network. | Do not pay with this requirement. Pick another `accepts[]` element on the profile's network, or report the mismatch to the operator. Do not switch profiles on your own. |
| `x402.invalid_asset_address` | The requirement's `asset` is not a contract address (C-strkey). | Do not pay with this requirement. Pick another `accepts[]` element, or report the requirement to the operator. |
| `x402.fees_not_sponsored` | The requirement's `extra.areFeesSponsored` is not the JSON boolean `true`. | Do not pay with this requirement. Pick another `accepts[]` element with sponsored fees, or report the requirement to the operator. |
| `x402.amount_conversion` | The requirement's `amount` is not a positive integer, or does not fit in a signed 128-bit integer. | Do not pay with this requirement. Pick another `accepts[]` element, or report the requirement to the operator. |
| `x402.muxed_contract_protocol_unsupported` | The W payee requires protocol 30 or later; the checked endpoint reports an older protocol. Before dispatch, a standard testnet call with `approval_nonce` answers `policy.approval_required`. A later protocol refusal keeps its x402 code. | Choose an eligible requirement or wait for the network upgrade. Preserve the full payee and id. |
| `x402.keyring_load_failed` | The signer cannot be loaded, for a reason that has no `auth.*` code of its own. | Do not retry. Ask the operator to check the profile's signer entry. |
| `x402.auth_entry_sign_failed` | `stellar_x402_create_payment` cannot read the signer's public key or sign the payer's authorization entry, for example because the keyring is locked. The message names the cause. `stellar_x402_authenticated_payment` reports this as `x402.payment_build_failed`. | Do not retry in a loop. Report it to the operator. |
| `x402.transaction_build_failed` | `stellar_x402_create_payment` cannot assemble the payment, for example because the re-simulation data does not decode. `stellar_x402_authenticated_payment` reports this as `x402.payment_build_failed`. | Do not retry in a loop. Report it to the operator. |
| `x402.receipt_parse_failed` | The input to `stellar_x402_parse_receipt` is neither a base64 `PAYMENT-RESPONSE` value that decodes to a `SettleResponse` nor a raw JSON `SettleResponse`. | Pass the `PAYMENT-RESPONSE` header value unchanged: no decoding, trimming, or re-encoding. |

## SEP-24 interactive POST contract

`stellar_sep24_interactive_url` performs the interactive deposit/withdraw
hand-off by `POST .../transactions/{op}/interactive` with a caller-supplied
SEP-10/45 JWT, and returns the interactive URL, transaction id, a hand-off note,
and `warnings`. The wallet never opens, scrapes, or follows the URL and transmits no KYC
field.

`anchor.sep24_invalid_interactive_url` means that the anchor returned an address
that is not HTTPS or carries a user name or password. Do not open an address
from another source instead; report the refusal to the anchor. When
`handoff_note` names a host outside the anchor domain, the person confirms that
host with the anchor before they enter data.

`sep24.chain_anchor_network_mismatch` from either anchor tool means that the
stellar.toml of the anchor declares another network than `chain_id`. Use an
anchor of the profile's network, or ask the operator for a profile of the other
one. When `warnings` says that the network was not checked, confirm the network
with the anchor before the person opens the URL.

Wire-contract note for anyone building the request the wallet relays: the
interactive POST body must be sent as `application/json` (form-urlencoded is
rejected by Anchor Platform with HTTP 500), and every value must be a JSON
string, not a native JSON type:

- `amount` is a string (`"10"`, not `10`).
- `claimable_balance_supported` is the string `"true"` / `"false"`, not a
  boolean.

If the anchor returns HTTP 500 on a request that looks correct, suspect a
form-urlencoded body or a non-string field value.

## Recovery quick reference

MPP codes are closed and redacted. Input/selection failures include
`mpp.challenge_invalid`, `mpp.challenge_ambiguous`,
`mpp.challenge_mismatch`, `mpp.challenge_expired`, `mpp.unsupported_method`,
`mpp.unsupported_intent`, `mpp.unsupported_mode`, `mpp.network_forbidden`,
`mpp.input_too_large`, and `mpp.input_unreadable`. The last one means that an
input file or stdin is missing, a link, no regular file, or unreadable: correct
the path. Approval/state/signing failures include
`mpp.approval_required`, `mpp.approval_invalid`,
`mpp.authorization_not_found`, `mpp.authorization_replayed`,
`mpp.authorization_indeterminate`, `mpp.state_unavailable`,
`mpp.simulation_failed`, `mpp.signing_failed`, and
`mpp.credential_too_large`. Observation failures are `mpp.receipt_invalid`,
`mpp.receipt_conflict`, and `mpp.reconciliation_unavailable`. Every commit checks
the approval again. A missing, expired, rejected or replaced approval returns
`mpp.approval_invalid`. The same code covers a different transport, authority,
target or simulated fee. Check the approval and prepared charge before proceeding.

The MPP calls that read the ledger, `stellar_sep47_discover` and
`stellar_sep48_preview_invocation` send the RPC credential of the profile.
`auth.keyring_not_found` means that its keyring entry is missing, and
`network.rpc_credential_refused` that its value cannot be used or that the
endpoint answered HTTP 401 or 403.
Ask the operator to store it with `stellar-agent profile enroll-rpc-credential --profile <name> --role <role>`.

A commit that cannot read the latest ledger returns `mpp.simulation_failed`, or
`network.rpc_credential_refused` for HTTP 401 or 403,
before it claims the authorization, so the authorization stays usable. A failed
simulation after the claim returns the same codes and leaves the charge
`indeterminate`. Check the authorization status before you retry.

`mpp.authorization_not_found` means no authorization matches the identifier
you supplied, including on a profile that has never prepared a charge. It is a
normal answer: correct the identifier or prepare a charge. Do not report it as
a wallet fault. `mpp.state_unavailable` means the durable state or a
prerequisite of it exists and cannot be used. Its store causes (unreadable or
unverifiable store, unreadable state key, capacity ceiling) are
operator problems that retrying will not clear.
Two refusals are exceptions, and each has its own
message: a concurrent update says that the state changed during this update, and
a held lock says that the MPP state or the approval store is locked. After
either one refuses a commit, check the status of the authorization first. For a
live authorization that is not claimed, repeat the MCP commit with the same
nonce. A refusal before the commit records its nonce leaves it usable, for
example while `approve` holds the approval store. If the repeat returns
`nonce.replayed` or `nonce.expired`, prepare the same challenge again. Reconcile
every uncertain or withheld outcome without signing again.
Its call cause is a malformed
identifier: the call was wrong. Correct it and retry. A malformed identifier
answers this way on every store state, so it never reveals whether a profile has
MPP state.

`wallet.clock_error` from an MPP command or tool means the host clock cannot be
read. The call refuses before it opens the store and changes no MPP state.
`stellar-agent mpp charge authorize` and `stellar_mpp_charge_commit` read the
clock again before they sign. A refusal there signs nothing and leaves the charge
and the commit nonce usable. Ask the operator to correct the host clock, then
retry. If the MCP commit then returns `nonce.expired`, prepare the same challenge
again.

The MPP verbs that write an audit row before returning (charge commit, record
receipt, reconcile, prune) answer an audit-log problem under its own `audit.*`
code rather than `mpp.state_unavailable`. The remedy is a different one: the MPP state file is intact and the audit log is what needs attention. Treat
`audit.chain_key_unavailable`, `audit.tip_anchor_mismatch` (reason
`unauthenticated_tail` included), `audit.tip_anchor_missing`, and
`audit.log_binding_changed` from an MPP verb exactly as the rows above say.

An audit error of `stellar_mpp_record_receipt` or
`stellar_mpp_reconcile_transaction` with `details.state_stored: true` means that
the receipt or the outcome is stored; only its audit row is not confirmed. The
commands `mpp receipt record` and `mpp settlement reconcile` answer alike. When
the audit log works again, repeat the call:

- The same receipt changes no state and writes the row. Another receipt refuses
  with `mpp.receipt_conflict`. Then reconcile the transaction.
- A repeated reconciliation asks the RPC server again and writes the row. If the
  server no longer holds the transaction, it answers
  `mpp.reconciliation_unavailable`, and the stored outcome stays. Read it with
  `stellar_mpp_authorization_status`.

If the failed write reached the log file, the repeat adds a second row.

`mpp state prune` on a profile with no MPP history succeeds with `pruned: 0`
once the profile's audit key is minted (`stellar-agent profile
rotate-audit-key <profile>`); like every audited verb it refuses without one,
here with `audit.chain_key_unavailable`.

For `mpp.approval_required`, wait for the operator and resume the exact stored
authorization. For replayed, indeterminate, withheld, signing, state, receipt,
or reconciliation ambiguity, do not retry commit or create another payment;
query authorization status and reconcile any known server transaction.

- Approval needed (`policy.approval_required`):
  ask the operator to run `stellar-agent approve --id <nonce> --profile <name>`, then repeat
  the call with `approval_nonce`.
- First-invoke gate (`toolset.first_invoke_approval_required`): the operator
  approves the nonce, then the agent repeats the same invocation.
- Approval not honorable on this tool (`policy.approval_required_unsupported`):
  operator must change policy or use a two-phase tool.
- Stale or used nonce (`nonce.expired`, `nonce.replayed`),
  cross-check disagreement (`simulation.divergence`, `network.rpc_divergence`):
  re-run the simulate step and
  commit promptly.
- Hard policy refusal (`policy.deny.*`, `policy.engine_required`,
  `network.mainnet_write_forbidden`, `network.protected_write_refused`): do not retry; only the operator can change
  policy or network posture.
- Halted profile (`profile.halted`, `profile.halt_unreadable`): stop and report
  the message to the operator; only the operator resumes the profile.
- If protected testnet refuses the action (`profile.protected_writes_unavailable`), report it to the operator.
- Network binding refusal (`network.endpoint_network_mismatch`,
  `network.endpoint_identity_unavailable`, `network.rpc_credential_refused`,
  `network.unsupported_protocol_version`, `network.envelope_signed_for_mainnet`,
  `network.envelope_signature_unverifiable`, `network.envelope_unsigned`,
  `network.account_not_found`): follow the [signed request guidance](#network-binding-codes-submit-layer). Do not resubmit the same
  envelope against the same endpoint; report the mismatch to the operator.
- Endpoint not ready (`network.endpoint_not_ready`) stops classic writes before
  the wallet signs or sends a transaction. On authenticated x402 a signed SEP-10 challenge
  may already have reached the server. Check its expiration before retrying
  once the endpoint is current; if the refusal
  persists, report the reason to the operator.
- Environment or key problems (`keyring.*`, `mcp.disabled_per_profile`,
  `audit.chain_key_unavailable`, other startup exits with code 1 or 2): operator-side;
  not agent-recoverable at runtime.

## Retained smart-account charges

Reset refuses while an intent remains open or retained. A closed and pruned intent does not block reset.

An open intent without an authenticated purpose permanently blocks reset for this profile. Continue with a new profile.

When an intent is open and the profile stores no `secondary_rpc_url`, the intent view reports that retained intents cannot close and asks for one.

When an intent is open and the stored endpoint configuration cannot load, the intent view reports that only stored endpoints that load close retained intents.

Snapshots containing signed intents or intent links require version 9 or later. Total-budget intent legs require version 16 or later. Writes use at least version 18 and preserve every committed higher floor. Contract payment provenance requires version 19; explicit operation provenance requires version 20; explicit approval origin requires version 21; pair ownership and checked sequence release provenance require version 22; the home domain of an authenticated x402 payment requires version 23. Records missing required intent fields refuse as unreadable. Readers that cannot account for the format refuse current and prepared snapshots.

An unavailable observation leaves retained charges unchanged while the policy check continues. Read-only tools and preparation requests do not acquire charge closure witnesses. The preparation of an MPP charge does, before its policy check.

Signing through a supplied secondary endpoint does not give that endpoint authority to close retained intents.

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
