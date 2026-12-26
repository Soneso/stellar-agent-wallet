# Security internals

Errors, guidance, logs, MCP stderr and CLI output never repeat a rejected value. Diagnostics name the argument, field, position or check and the accepted form. The rule covers policy semantics, policy keys outside the schema, credential registries and names, URLs, configuration values, profile names that resolve to no profile and CLI usage errors. Profile, policy, halt-marker, and credential-registry syntax errors report line and column. Foreign errors that can carry rejected input are reduced to a fixed error class at the wallet boundary, including their Debug forms and source chains.


See [Mainnet configurations and scope](../getting-started.md#mainnet-configurations-and-scope)
for build configuration, admitted operations, and exclusions.

This document describes the cryptographic primitives behind the Stellar Agent Wallet guardrail spine: the approval attestation, the hash-chained audit log, the wallet unlock window, the nonce scheme, the V1 policy evaluator, and the smart-account auth digest. It is written for a maintainer or security reviewer who needs the byte-level detail, not the operator-facing model. For the model itself see [Concepts](../concepts.md); for how the crates fit together see [Architecture](architecture.md).

The CLI and MCP server share attestation, audit, nonce, policy, and auth-digest primitives. The unlock window protects CLI `--secret-env` seeds. MCP signs through keyring handles without `Wallet::unlock`. Testnet is the default. Mainnet operation admission depends on build configuration and installation setup. Policy evaluation, sealed authorization, signing checks, and submit checks are independent boundaries. The wallet's own signing paths sign mainnet payloads only under mainnet authorization. The library signers enforce it too: every `Signer`, the public keyring handle included, signs a mainnet transaction or Soroban authorization payload only under a mainnet authorization. Raw payload constructors refuse mainnet; checked transaction and Soroban payload constructors bind their authorization's actual chain (`AuthorizedSorobanAuthPayload<C>`, with `MainnetSorobanAuthPayload` as its mainnet alias). Public authorized Soroban wrapper signing works for Testnet in both builds and for Mainnet with `mainnet-write`. Code running as the same OS user with access to a keyring entry can read its seed directly. The keyring entry is the custody boundary. Ordinary submission refuses the declared mainnet passphrase or known mainnet host before RPC. Authorized consumers bind each action to its endpoint, signer, policy, authority, audit state, and window reservation. CLI Allow uses policy authority without a passkey ceremony. CLI RequireApproval uses verified passkey consent. Both retain setup, signed policy minimums, and sealed authorization.

## Contract payment API

The network crate's `contract_transfer_fee_cap_for_requirements` selects a full transaction
bound from verified signed metadata, with a standard-testnet default.
Protected profiles refuse missing signed metadata with `validation.contract_transfer_fee_cap_required`.
`contract_transfer_fee_cap` delegates with default protections for `chain`.
`check_contract_transfer_fee_cap` compares the full u64 total against that cap.
See [contract fee bounds](contract-payment-fees.md) for signatures, authority,
reporting, and the default's measurement basis.

`stellar_agent_core::sac_payment` inspects a classic asset transfer from an
unmuxed G source to a C recipient. These primitives grant no execution or
signing authority. Approval records retain the context needed to verify the
envelope again when they are displayed or used.

`verify_contract_call` classifies every envelope a pay or claim route receives,
before any account read, approval, grant, nonce, hold, signer, or request. An
envelope with a contract call passes only as one verified transfer for the
asset argument. A claim passes no context, so every contract call refuses.
`contract_intake` applies this rule to the envelope first and then
`refuse_contract_destination` to the destination. `allow_opaque_signing` and an
allow-all policy are not asked. Mainnet mode, admission and feature refusals
keep their precedence. The SEP-43 transaction tools keep their own policy
decision for the same envelope.

Contract payments use one owner for each step:

| Step | Owner |
|---|---|
| Bid, resource fee, total and cap | `check_sac_payment`, which verifies the transfer, compares it with the intent and validates the data under the smaller of the current cap and the intent bound |
| Fresh preparation | `build_sac_payment` |
| Approved envelope at another sequence and deadline | `resequence_sac_payment` |
| Presented envelope | `rebuild_sac_payment` |
| Payer balance and required trustline | `check_payment_spendable`, `payer_line` |
| Second endpoint | `classic_witness`, which compares the payer's entries and a recording simulation |
| Authorized transaction | `match_envelope`, which calls `check_sac_payment` and then `same_except_schedule` with the retained envelope |

A protected contract signature requires a canonical record that holds the
approved envelope. The signed transaction differs from it only in sequence and
maximum time. The simulation that supplies the resource data runs during
preparation, on the primary endpoint only. After the approval the primary
endpoint simulates nothing, and the route selects no fee.

The final transaction binds the second endpoint's evidence. When a comparison is
required, the oracle runs its own simulation of the transfer. It must report the
approved footprint and restoration indices in order. Its resource fee must
lie between 1 and the cap less the approved bid. Its resource limits are not
compared. Neither oracle answer may trail the primary endpoint's readiness
ledger by more than two ledgers. An oracle ahead of that ledger passes. Without
a required comparison, outdated approved data can reach the network and cost the
fee, at most the cap.

| Interface | Contract |
|---|---|
| `SacPaymentContext::new(chain: Caip2, asset: IntentAsset) -> Result<SacPaymentContext, WalletError>` | Owns validated native or issued asset facts. Deserialization repeats validation; fields are private. `chain()` and `asset()` expose immutable facts. |
| `verify_sac_payment(envelope_xdr: &str, context: &SacPaymentContext) -> Result<VerifiedSacPayment, WalletError>` | Uses the bounded envelope reader and proves the transfer shape, source, amount, SAC identity and authorization. |
| `VerifiedSacPayment::context(&self) -> &SacPaymentContext` | Returns the validated context. |
| `VerifiedSacPayment::transaction(&self) -> &Transaction` | Returns the exact inspected transaction. |
| `VerifiedSacPayment::invoke(&self) -> &InvokeContractArgs` | Returns the exact transfer invocation. |
| `VerifiedSacPayment::policy_args(&self) -> serde_json::Value` | Returns full C destination, classic asset, decimal amount, numeric sequence and total fee, and the absent memo. |
| `VerifiedSacPayment::summary(&self) -> ClassicSummary` | Returns `SacTransfer` with the full recipient and available inclusion and resource fee components. |
| `VerifiedSacPayment::intent_payload(&self, explicit_inclusion_bid_stroops: Option<u32>) -> IntentPayload` | Returns `ContractPay`; an absent bid differs from an explicit zero. |
| `envelope_decode::decode_pay_args_with_context(envelope_xdr: &str, context: Option<&SacPaymentContext>) -> Result<Result<serde_json::Value, EnvelopeDecodeError>, SacPaymentError>` | Takes the facts of a contract payment from `verify_contract_call`, whose refusals are the outer error. Other envelopes use classic payment decoding, whose failure is the inner error. |
| `PendingApproval::new_sac_payment_pending(envelope_xdr: String, context: SacPaymentContext, process_uid: String, ttl_ms: u64) -> Result<PendingApproval, WalletError>` | Builds an approval with verified summary facts. Zero lifetime and expiry overflow refuse. |
| `operation_entry::contract_pay_base(chain: Caip2, source: &str, policy_digest: [u8; 32], memo: MemoFact, cap: ContractTransferFeeCap) -> Result<IntentBase, WalletError>` | The network library binds the supplied total cap in the canonical base. |
| `operation_entry::contract_pay_identity(intent: &ClassicIntent) -> Result<[u8; 32], WalletError>` | Returns the canonical digest for `ContractPay`; other payload kinds refuse. |
| `ContractTransferFeeCap { stroops: u32, signed: bool }` | Supplies one total bound. The flag describes provenance and cannot establish signed-policy authority. |
| `ContractTransferFeeLimits { total: ContractTransferFeeCap }` | Holds the single supplied bound. |
| `validate_sac_payment_data(payment: &VerifiedSacPayment, explicit_inclusion_bid_stroops: Option<u32>, limits: ContractTransferFeeLimits) -> Result<SacTransferFee, WalletError>` | Checks forward key allowances, restoration indices and fee arithmetic without simulation evidence. |
| `SacTransferFee { total_stroops: u32, inclusion_bid_stroops: u32, resource_stroops: u32 }` | Returns the checked decomposition of the envelope fee. |
| `refuse_contract_destination(destination: &str, memo: bool) -> Result<(), SacPaymentError>` | Refuses a canonical W destination with `Unavailable`, and a canonical C or W destination that carries a memo with `MemoUnsupported`. Other text passes to its own checks. |
| `verify_contract_call(envelope_xdr: &str, context: Option<&SacPaymentContext>) -> Result<Option<VerifiedSacPayment>, SacPaymentError>` | Returns the payment of an envelope that is exactly one verified transfer, and `None` for an envelope without a contract call or for unreadable XDR. Refuses one transfer with a memo with `MemoUnsupported`. Refuses every other contract call, any contract call without context, and an oversized envelope with `Invalid`. |
| `TxSignRequest<'a>::sac_payment_context: Option<&'a SacPaymentContext>` | Proves a contract transfer for a payment consumer before the endpoint probe. `CheckedAuthorizationError::ContractPayment` keeps the closed code through the wallet and signing-path errors. The pay routes pass the context of the asset argument. |

`VerifiedSacPayment` has private construction and no deserializer. It accepts
signed envelopes for inspection without authenticating their signatures.
The envelope must be v1, contain one `InvokeContract` operation named
`transfer`, and carry exactly Account, Contract and I128 arguments. Amounts
are in `1..=i64::MAX`. The payer equals the unmuxed transaction source; an
operation source is absent or identical. Forward asset and network derivation
must produce the invoked SAC. Exactly one SourceAccount authorization must
have the identical invocation root and no children.

The validator treats footprint keys as optional allowances:

| Asset and payer | Read-only | Read-write |
|---|---|---|
| Native | SAC instance | Payer account, persistent recipient balance |
| Issued, payer differs from issuer | SAC instance, issuer account | Payer account, payer trustline for that asset, persistent recipient balance |
| Issued, payer is issuer | SAC instance, issuer account | Issuer account, persistent recipient balance |

Every key may occur at most once across both lists. An issuer payer has no
trustline allowance. A balance is never read-only. The instance may instead
be read-write only when indexed for restoration. Restoration indices preserve
supplied order, strictly increase, stay within the read-write list, and name
only the persistent instance or recipient balance. No supplied key or index
is sorted, repaired or promoted.

Resource fees must be nonnegative and representable as u32. Checked subtraction
of resources from the full transaction fee yields the inclusion bid. A supplied
explicit bid must equal it. The full fee, including restoration, must fit the
supplied cap. There is no separate resource ceiling and this validator selects
no default or policy consent.

`ContractPay` uses payload tag 4. Existing payload tags and canonical bytes
remain unchanged. The destination, classic asset, amount and explicit-bid
option follow the base, which binds the total fee cap. Classic builders refuse
this payload. The stored context and the cap's `signed` flag confer no authority.

Contract approval records carry optional validated context in approval TOML.
Classic records omit it and retain their bytes. Using a reopened record checks
the envelope digest, forward asset proof and every stored contract summary fact. Attestation,
presence and witness verification also bind the context to the active chain.
Malformed but safely shaped destinations remain listable, rejectable and
collectable; using them refuses. Unsafe shapes and cross-kind context fields
refuse file decoding. The store keeps its exclusive sidecar lock and atomic
file replacement.
An older reader may refuse files containing contract payment records.
Compatibility covers existing G/M records read by this reader.

Approval JSON, local and remote pages, and CLI summaries show the full C
recipient. Available resource and inclusion fees accompany the total fee.
An intent supplies its total bound. `PendingApprovalView::sac_payment` checks
the retained entry against that intent and the current verified policy. The
consent refuses an entry whose chain, bid, footprint or total no longer fits the
intent and the current cap.
It displays the smaller intent and policy cap, with `signed_policy` or
`testnet_default` provenance. An envelope-only record supplies no cap or origin.
The CLI confirmation and the MCP approval show the bid, resource fee, total and
cap from the same verified summary and fee parts.

Policy evaluation sees a Payment value leg. A G-only deny list does not list
a C recipient; a mixed G/C list can. C recipients supply no account home-domain
identity. Reserve and balance-floor criteria charge the entire transaction fee.
Payment audit records redact C destinations and hash their complete canonical
text. Generic audit conversion retains its existing behavior.

`SacPaymentError` is carried by `ValidationError::SacPayment` through
`WalletError`. Its closed wire codes are:

| Reason | Code |
|---|---|
| `Unavailable` | `validation.contract_payment_unavailable` |
| `WitnessUnavailable` | `validation.contract_payment_witness_unavailable` |
| `AssetContractNotDeployed { context }` | `validation.asset_contract_not_deployed` |
| `ArchivedEntry { key_sha256 }` | `validation.contract_payment_archived_entry` |
| `MemoUnsupported` | `validation.contract_payment_memo_unsupported` |
| `FeeConsentRequired` | `validation.contract_transfer_fee_cap_required` |
| `FeeExceeded` | `validation.contract_transfer_fee_exceeded` |
| `Footprint` | `validation.contract_payment_footprint` |
| `Invalid` | `validation.contract_payment_invalid` |
| `SimulationInvalid` | `validation.contract_payment_simulation_invalid` |

The instance-unavailable reason carries validated context so its text safely
names the asset and network. It states both possible causes, never deployed
or not restorable, and explicitly makes no diagnosis. An empty instance read
alone cannot distinguish those causes. This module performs no instance reads
or simulations and produces no simulation diagnoses. `validate_sac_payment_data`
returns `ArchivedEntry` for an indexed key other than the instance or recipient
balance, after the index order and range checks and before the footprint check.

Every non-None memo receives this fixed refusal:

> The network rejects a memo on a contract invocation. Remove the memo.

The memo rule follows supplied protocol facts identifying `stellar-core`
v29.0.0 and v30.0.0, `src/transactions/TransactionFrame.cpp`,
`validateSorobanMemo` and `commonValidPreSeqNum`. Atomic same-transaction
restoration follows supplied protocol 29/30 facts identifying
`InvokeHostFunctionOpFrame.cpp`, and the protocol 30 host's
`src/e2e_invoke.rs` restoration processing and `src/host/data_helper.rs`
persistent instance definition. These are source references for supplied
facts, not a claim of independent local source verification. The local XDR
30.0.0 definition establishes the V1 extension and read-write index encoding.
Offline fixtures prove the wallet checks; they do not measure live restoration.

Supplied measurements were taken on 2026-11-12, testnet protocol 30, ledgers
5698460 to 5698955. All fees below are stroops. Each row contains three
successful runs with deployed asset contracts and checked balance presence.
The source was G and authorization was SourceAccount.

| Case | Ledgers | Resource minimum/submitted | Inclusion bids | Submitted totals | Charged |
|---|---|---|---|---|---|
| Native existing balance | 5698461 / 5698708 / 5698952 | 11,085 | 100 / 200 / 100 | 11,185 / 11,285 / 11,185 | 6,276 |
| Native missing balance | 5698462 / 5698709 / 5698953 | 119,874 | 100 / 200 / 100 | 119,974 / 120,074 / 119,974 | 100,874 |
| Issued existing balance | 5698463 / 5698710 / 5698954 | 11,328 | 100 / 200 / 100 | 11,428 / 11,528 / 11,428 | 6,499 |
| Issued missing balance | 5698464 / 5698711 / 5698955 | 121,022 | 100 / 200 / 100 | 121,122 / 121,222 / 121,122 | 102,002 |

Charged inclusion was 100 throughout. Supplied mainnet rent and TTL calculations
give 374,605 stroops for a new balance entry alone. Applying the measured
testnet reservation ratio of approximately 1.28 gives an estimated 480,000
stroops. Twice that estimate, rounded to one significant digit, motivates
the 1,000,000 stroop (0.1 XLM) default cap. This module applies only a
supplied cap. These mainnet figures are
computed or estimated, not measured. Restoration was not measured.

## Two sessions on one profile

Here, a host means one data root and one OS keyring user.
Profiles under another data root on the same platform keyring are not compared.
The table distinguishes tested properties from operational claims that are not pinned.

| Mechanism | Scope | Lock lifetime | Result under contention | Across a restart | Exceptions and evidence per claim |
|---|---|---|---|---|---|
| Nonce replay window | Per `WalletServer` instance; one server per process. Instance scope: not pinned. | In-process mutex for replay-window access; lifetime: not pinned. | Reusing a nonce refuses: `replay_rejected` in nonce `replay_rejected.rs`. Mint and verify: `mint_verify_round_trip_happy_path` in `crates/stellar-agent-nonce/tests/nonce/mint_verify_round_trip.rs`. | Every mint in one process shares one boot salt: `boot_nonce_stable_within_process` and `boot_nonce_must_be_identical_across_instances` in `crates/stellar-agent-nonce/tests/nonce/boot_nonce_invalidates_pre_restart.rs`. A fresh salt per process: not pinned. | A different boot salt changes the HMAC: `mint::tests::compute_tag_differs_on_boot_nonce`. A nonce from another boot therefore fails authentication; an actual process restart is not pinned. A changed salt fails authentication: `a_changed_salt_byte_fails_verification` in `crates/stellar-agent-nonce/tests/nonce/salt_binding.rs`. |
| Sequence floor | Advisory per MCP server and source account. Scope: not pinned. | In-process mutex during tracker access; lifetime: not pinned. | Bounded catch-up never invents a sequence: `sequence_floor::tests::proceeds_with_stale_value_after_window_exhausted` in network. An outer bad sequence maps to `submission.sequence_number_stale`: `get_failed_outer_tx_bad_seq_yields_sequence_number_stale` in network `submit_integration.rs`. Under checked pair policy, atomic pre-sign pair admission under the window lock excludes concurrent signers before signing: `policy_state::ledger::tests::checked_pair_admission_is_atomic_before_signing`. | The advisory floor is lost; restart behavior: not pinned. Durable protected pair ownership survives store reopen: `policy_state::ledger::tests::checked_pair_admission_survives_restart_and_handoff`. Actual process restart: not pinned. | Under ordinary Testnet policy a race between processes can still reach submission and fail stale; that process race is not pinned. Under protected policy, durable pair admission refuses a second signer before signing even when the advisory floor is stale or absent. |
| Pool allocator | One shared `ChannelPool` instance. | Exclusive in-process lease until release: `n4_m8_exactly_n_succeed_m_minus_n_exhausted_immediately` in `crates/stellar-agent-pool/tests/concurrency.rs`. | Full pool refuses immediately: `acquire_returns_exhausted_immediately_when_full` in the same file. | Two processes using one pool state can lease the same channel; not pinned. | A collision surfaces as a sequence refusal at submit, with no authorization effect; cross-process behavior: not pinned. |
| Keyring store registration and entries | Registration is per process, last writer wins; not pinned. Persistent entries are shared. | Backend registration has no cross-process exclusion; not pinned. | A rotation through one headless handle is read by another at its next read: network `keyring::tests::a_rotation_is_visible_to_another_headless_store_handle`. | Entries persist; an actual restart is not pinned by the two-handle test. | Platform-keyring rotation visibility is not pinned by the headless test. |
| Receipt store | Per receipt file. | Advisory sidecar lock during mutation, with bounded retries: core `profile::receipt::tests::a_held_sidecar_lock_refuses_a_write_after_the_bounded_retry`. | Duplicate envelope: `the_same_envelope_twice_reports_already_present`; source and sequence: `a_second_submission_at_the_same_sequence_is_refused`; approval: `approval_hold_survives_reopen_and_refuses_another_sequence`, all in core `profile::receipt::tests`. Wire mapping under lock contention: not pinned here. | Approval identity survives reopen: the approval-hold test. Actual restart: not pinned. | With ordinary receipt policy a failed receipt frees its sequence; protected pair policy requires checked release evidence independently of display status: `a_settled_receipt_does_not_block_the_same_sequence`. |
| Audit writer | Per audit log sidecar, across sessions. | A held sidecar lock refuses a second acquire: core `audit_log::lock::tests::second_acquire_returns_file_locked`. After a rotation the active path stays locked: core `audit_log::writer::tests::post_rotation_active_path_is_locked`. A second session that opens between the rotation's rename and its new active file refuses: core `audit_log::writer::tests::a_second_session_inside_a_rotation_refuses`. The lock is held from open through every write and rotation until the writer drops: core `audit_log::writer::tests::the_writer_lock_spans_the_whole_writer_lifetime`. | A held writer lock maps to `audit.chain_key_unavailable` with message sub-code `audit.writer_locked`: network `audit_acquisition::tests::writer_locked_refusal_names_the_holder_and_recovery_without_a_path`. A second session's value pre-flight end to end: not pinned. Reset refuses with that code: CLI `profile_window_reset::audit_writer_contention_keeps_window_state_unchanged`. | The OS releases the lock when its holder exits; actual process death is not pinned. | Reset acquires the audit writer first: `profile_window_reset::both_locks_refuse_with_the_audit_code_first`. The key-scope check reserves the tip-anchor entry the writer reads: network `keyring::tests::key_scope_reserves_the_audit_writer_tip_anchor`. Readers do not take the writer lock: core `audit_log::writer::tests::readers_take_no_writer_lock`. |
| Operator-credential store | Per store path. Enrollment, removal, enrolled sign-count updates, and policy sign-count checks are its writers. | Advisory sidecar lock (the store path plus `.lock`) held across load and atomic replacement, with bounded retries; the sidecar is never deleted. | Concurrent writers keep every enrollment and never lower a counter: core `approval::operator_credentials::tests::concurrent_enrollments_preserve_both_entries` and `concurrent_counter_updates_never_regress`. A stale writer cannot restore a removed record: `removal_cannot_be_undone_by_stale_writer`. A held lock refuses `enroll`, `update_sign_count`, and `remove` with `ApprovalError::WriterLocked` (`approval.writer_locked`) and writes nothing: `held_lock_refuses_every_mutation_without_writing`. `check_policy_sign_count` takes the same write lock; that test does not exercise it. | The store file persists; actual restart is not pinned. | Reads take no lock and see either the old or the new file. That claim is not pinned. |
| Approval and MPP stores | Per store path. | Approval lifetime lock; MPP operation lock. | Exclusion refuses without waiting: core `approval::store::tests::second_opener_returns_writer_locked`; MPP `store::tests::lock_contention_fails_without_mutation`. Codes are `approval.writer_locked` and `mpp.state_unavailable`; wire mapping is not pinned by those store tests. | Durable state remains; actual restart is not pinned by these contention tests. | These locks do not authorize a transaction. That negative claim is not pinned. |
| Counterparty cache | Per profile cache. CLI list, refresh, warm-up and MCP startup pass the one-hour `DEFAULT_TTL`; this caller choice is not pinned by a test. | Refreshes and key rotations hold the cache lock; `concurrent_refresh_second_gets_writer_locked` in network `counterparty_cache_integration.rs` and `both_rotation_commands_refuse_during_a_refresh` in CLI `profile_counterparty_key.rs`. | Fetch time is authenticated: network `counterparty::cache::tests::hmac_v2_different_fetched_at_returns_mismatch`. Reads recover that time from the file body: `counterparty::cache::tests::write_and_read_cache_round_trip`. Listing skips expired entries: `expired_cache_entry_is_skipped_by_list_cached`. Expiry at equality and the five-minute future-fetch tolerance: the `is_expired_*` unit tests and `future_fetch_tolerance_is_five_minutes`. Snapshot filtering: `snapshot_keeps_only_live_bindings`. | The disk cache persists. Listing checks expiry when it reads; snapshot construction filters once, and later queries do not recheck time. Actual restart is not pinned. | The stale-return setter exists only under `test` or `test-helpers` and has no production caller. Opt-in fallback on a transient failure until one TTL past expiry, including the deadline: `stale_if_error_returns_expired_hmac_verified_cache_entry` and `stale_fallback_permitted_at_grace_deadline`. Refusals: `stale_fallback_refused_one_nanosecond_past_grace_deadline`, `stale_if_error_refuses_entry_past_grace_bound`, `stale_if_error_refuses_permanent_fetch_failure`, `stale_read_refuses_an_entry_fetched_in_the_future`, and `stale_if_error_false_ignores_stale_cache_on_failure`. `stale_if_error_false_fail_closed_no_stale_return` pins that a failed fetch without a cached entry refuses. Expired fallback evidence cannot enter newly constructed policy snapshots. |
| Per-period admission | Classic reservations and standard testnet x402 authorization usage share persisted window accounting. Mainnet x402 intent minting reserves window headroom. Intent consumption records the debit before signed re-simulation. | Comparison and persistence under the window lock; not pinned. | Classic refusal: network `submission_record_integration::a_reservation_the_window_cannot_admit_is_refused_as_a_policy_denial`; standard testnet x402 refusal before signing: MCP `x402_audit_gate_integration::window_admission_refusal_precedes_signing`. | State is persisted; actual restart is not pinned by these admission tests. | A second reset handle cannot enter during the recorder: network `policy_state::store::tests::reset_holds_window_lock_during_recorder`. |
| x402 usage after a later failure | On standard testnet, admitted usage stays charged after a later failure. A consumed mainnet payment intent retains its debit after a later failure. An intent releases its holds through invalidation or expiry only before its signing claim. | The admission lock ends before the later payment attempt. Lifetime: not pinned. | A later testnet failure does not refund usage: MCP `x402_audit_gate_integration::post_admission_failure_keeps_spend`. | Actual restart after that failure: not pinned. | The admission-refusal test in the preceding row pins the before-signing boundary separately. |
| Authorization per process with a durable record of single use | Per-profile authorization records and holds persist in the window store, carrying `max_time` and `unsigned_envelope_sha256` for classic pair ownership. `a_mint_records_the_authorization_its_holds_and_its_reservation` in network `policy_state::ledger`. | Mint, claim, consume, and invalidation run under the state lock. Claim retention: `an_invalidation_after_the_claim_keeps_the_holds` and `an_expired_claim_keeps_its_spend_counted`. Mint contention: `a_held_lock_refuses_a_mint`. Two store paths over one keyring entry: `two_paths_mint_one_approval_once`. Consume pin reread: `a_consume_rereads_the_pin_under_its_lock`. Invalidation under the lock: `every_store_transition_takes_the_entry_lock`. | A second consume refuses without rewriting the file: `a_second_consume_refuses`. An approval nonce stays single use while its approval can be presented: `an_approval_nonce_is_single_use_within_retention`. Through a reset and pruning: `a_reset_keeps_every_record_whose_approval_can_be_presented` and `a_reset_settles_a_record_minted_ahead_of_the_store_clock`. Claimed pair owners survive authority expiry, invalidation, compaction, and reset until checked release; unclaimed open authorizations release on expiry or invalidation. | A reopened store refuses a second claim and approval reuse: `a_reopened_store_cannot_claim_twice_or_mint_the_approval_again`. Actual process restart: not pinned. | Concurrent mints produce one open record: `concurrent_mints_of_one_content_yield_one_open_record`. Invalidation releases holds without reopening authority: `an_invalidation_releases_the_holds_and_never_reopens`. All named tests are in network `policy_state::ledger`. |

The receipt store remains an unanchored map; a missing file reads as empty.
It backs duplicate source-and-sequence refusal, duplicate-envelope refusal,
approval-nonce checks, reconciliation identity, approval-consumption repair,
and operator-clear state. The chain refuses a reused source sequence after
receipt loss or rollback. At the MCP gate's approval-nonce check, the receipt
hold refuses before the pending store opens, after proof-field decoding.
Standard testnet x402 and SEP-43 sign-only approvals then check the nonce's own marker.
A direct rule commit checks its marker outside this gate, after the policy gate and before it opens the pending store. It decodes its proof fields after the payload checks.
It reads the attestation key after these checks, with both snapshot locks released.
Before consumption it rereads the current entry and clock under both locks,
checks that entry's expiry against the protected floor, and verifies its proof.
Toolset invoke also checks the rule approval's protected nonce marker before opening pending.
For a present payload of direct rule commits, x402 and SEP-43 sign-only approvals, expiry and the protected floor precede rejection and consumption tombstones.
Toolset invoke checks only the protected floor before matching the entry kind.
Without a matching marker, a rejected entry above that floor returns JSON-RPC error `-32602` with `toolset.gated_missing_approval_nonce`, even if expired.
Testnet payment, account-creation and trustline commits read only the floor, after those tombstones and the subject check, before the attestation key loads.
An unreadable or malformed record refuses them with `policy.approval_required`.
Classic MCP commits check arguments, addresses, the endpoint and policy before this approval gate.
The receipt covers the
window in which a tombstone write is still owed, and the approval's lifetime,
the single-use commit nonce and the chain bound that window. On mainnet the
CLI reads the approval record by operation and can commit the consent first.
It runs its receipt check after that commit and before it verifies the proof
against the durable record. A receipt that names the nonce refuses with
`approval.consumed`, unless its attempt is a checked non-inclusion of the
admitted canonical operation, and an unreadable receipt store refuses with
`submission.record_unavailable`.

Both durable consent verifiers require the caller's admitted operation ID.
They verify proof, clocks, current policy and presence before comparing that ID.
An absent ID refuses with `approval.binding_mismatch`; another ID refuses with
`approval.consumed`. Pending and Consumed records use the same comparison.
Valid consent for the same operation supplies a witness. The existing locked
transaction still decides authorization, lineage and use, with its ordered recheck.

Consumed inbox snapshots are immutable. Rejection returns false without a write.
Consumption with the same digest and outcome also returns false without a write.
A changed digest or outcome, or consumption of Rejected, returns `InvalidEntry`.
Load validation refuses Consumed or Rejected as a consumed row's original kind.
These refusals preserve recovery disposition and the original signed fields.

Session collection grants bind the complete serialized consumed snapshot.
The callback runs only on consumed rows and supplies trusted caller evidence.
Removal, collection and replacement invalidate the grant; reopening starts empty.
Ordinary insertion, bound recovery insertion and capacity projection share GC
eligibility. Expired-only GC retains live consumed rows even with evidence.
Receipt fallback still requires submitted and approval-consumed flags in the
matching state root. The receipt map remains unanchored.
Collection removes inbox payloads only. Window consumption, protected spent
markers, receipt holds and MPP authority retain their existing lifetimes.

Under a policy with a stateful criterion, the window store refuses an envelope
hash that any pending or confirmed record carries. Unlinked window entries leave
through an accounting decision; total debits require their own release proof.
Checked pair releases, detached recovery obligations, and unresolved pair owners
survive compaction and reset, and `OperatorCleared` accounting rows remain
admissible for checked recovery without double release or double charge.
Classified bound signed-intent window legs keep counting through witnessed ledger expiry plus their admitted window. Longer queried windows can extend that horizon. Timelock schedules also require a terminal witness.
Intents without an authenticated purpose or execution bound never close and count indefinitely.
For ordinary submission without window entries, a byte-identical resend after a
lost receipt can reach the chain, which does not apply the consumed sequence
twice. Authorized recording checks existing reservations even with no recorder entries.
After receipt loss, if an unexposed byte-identical resend is refused after its
pending row for a reason other than duplicate reservation, the recorder
attempts to close the row. The attempt is best-effort. If written, the
settlement lookup reads that row for the original submission too, unless the
original's outcome row is newer. An exposed refusal leaves the pending row open.

Legacy reservation reconstruction needs a retained pending reservation and one of two
paths. A standard testnet success report restores the receipt through `finalize_receipt` before
the window records the answer. A committed accounting expiry rebuilds it
through `project_accounting_expiry`. An operator clear after an acknowledged
`NOT_FOUND` beyond retention restores the transaction identity too. Without a retained
reservation, that path loses the reconciliation identity. Legacy reconstruction
does not recover the approval nonce, so the owed approval-consumption repair is
lost, and the previous operator-clear state is lost. The pending audit row
carries the approval nonce but not the time bound or the submission ledger.
Checked recovery can instead reconstruct a receipt from authenticated
operation facts, including its approval nonce. Receipt projection follows the
decision commit and leaves the pending value-action row owed.

## Attestation primitive

When the operator runs `approve`, the wallet records an HMAC-SHA256 attestation that proves the keyring holder ran the command. The primitive lives in `crates/stellar-agent-core/src/approval/attestation.rs`.

### Canonical input

`compute_attestation(key, binding, approval_nonce, envelope_sha256, process_uid, lifetime)` feeds the version 3 HMAC in this order:

```text
mac.update(b"stellar-agent-approval-attestation:v3")
mac.update(u32_be(len(profile_name)))   mac.update(profile_name)
mac.update(u32_be(len(chain_id)))       mac.update(chain_id)
mac.update(u32_be(len(approval_nonce))) mac.update(approval_nonce)
mac.update(envelope_sha256)
mac.update(u32_be(len(process_uid)))    mac.update(process_uid)
mac.update(u32_be(len(kind)))           mac.update(kind)
mac.update(u64_be(created_at_unix_ms))
mac.update(u64_be(expires_at_unix_ms))
```

Lengths count UTF-8 bytes, encoded as big-endian `u32` with saturation at `u32::MAX`.
The 37-byte tag has no length prefix or NUL terminator; the digest is 32 bytes with no prefix.
The tag separates this HMAC from every other use of the key.
The profile name and CAIP-2 chain id make a blob unverifiable under another profile or chain.
A layout change bumps the tag; blobs under the previous tag do not verify.

All five variable-length fields carry a big-endian `u32` length prefix. The prefixes encode every field boundary, so inputs that split into different fields hash differently. A known-answer test pins the exact layout so an accidental change to the preimage is caught.

### Key custody

The key is the profile's `attestation_key_id` keyring entry, a 32-byte secret. The module takes the key as `&[u8; 32]` and implements only the HMAC. The caller loads it from the platform keyring into a `Zeroizing<[u8; 32]>`, passes `&*key`, and drops the guard immediately after the call. No key bytes are returned, transmitted, or written to disk.

### Constant-time verify

`verify_attestation(...)` recomputes the expected tag and compares with `subtle::ConstantTimeEq` to avoid timing side-channels. It returns a plain `bool`; the consumer never branches on partial-match progress.

### Process-uid binding and non-replay

`process_uid` identifies the OS user of the approving process: the numeric uid on Unix, and the process token user's SID string on Windows. Binding it into the HMAC gives cross-account-on-host non-replay: a blob minted by uid `1000` does not verify when presented by uid `2000`, because the recomputed tag differs. The attestation proves the keyring holder ran `approve`; it is not a proof that a human clicked "yes" in an agent UI.

### Key rotation invalidates pending approvals

The attestation tag is keyed by the live `attestation_key_id` entry. Rotating that key changes the HMAC key, so every already-minted attestation in the pending store fails verification on the next `_commit`. The operator re-runs the simulate-and-approve round trip for those attestations. Unattested pending requests can still be approved under the new key.

### Kind-specific digests

Four approval kinds bind extra fields by hashing them into the 32-byte slot that `compute_attestation` treats as `envelope_sha256`. Each uses a versioned domain-separation tag. A layout change bumps the tag, and digests under the previous tag do not verify.

- `ToolsetFirstInvokeGate`: `compute_toolset_gate_digest` hashes `TOOLSET_GATE_DOMAIN_TAG` (`stellar-agent-toolset-grant:v2`) first. Length-prefixed `toolset_name`, `install_id`, `package_version`, `package_shasum`, `capability`, `destination`, and `asset` follow, then `amount_min_stroops` and `amount_max_stroops` as fixed-width big-endian `i64`. The destination is the stored text: a G, M, or C address for `sign-payment`, or a C-strkey for `sign-rule-create`. `verify_toolset_gate_attestation` recomputes this digest and feeds it through `verify_attestation`.
- `TrustlineClawbackOptIn`: `compute_trustline_clawback_opt_in_digest` hashes `TRUSTLINE_CLAWBACK_OPT_IN_DOMAIN_TAG` (`stellar-agent-trustline-clawback-opt-in:v1`) followed by length-prefixed `network`, `code`, `issuer`. The code is compared exactly, because asset codes are case-sensitive.

- `RuleProposalSimulated`: `rule_proposal_digest` hashes `PROPOSAL_DIGEST_TAG` (`stellar-agent-rule-proposal:v2\0`) followed by account, network passphrase, chain id, summary line, snapshot version, context variant and payload, name, optional expiry, signers, policies, authorization rule ids, then override flags.
  Strings and byte values carry big-endian `u64` lengths; lists carry big-endian `u64` counts and preserve item order.
  Integers are big-endian `u32`; variants, optional presence markers, booleans and flags occupy one byte.
  Context variants are Default (0), CallContract (1), and CreateContract (2), with contract strkey or Wasm hash hex as applicable.
  Each signer encodes kind (Delegated 0, External 1), optional address, optional verifier, optional public-key bytes, then proposer status.
  Each policy encodes address, then base64 XDR parameters.
  The flag byte uses bit 0 for mutable verifiers and bit 1 for unknown verifiers.
- `MppChargeSimulated`: the shared HMAC binds the prepared artifact hash. The store verifier also compares the stored profile and chain with the binding.

The classic intent digest is separate from these four.
A version 6 protected consent binds it in the attestation's subject slot.
`approval::intent::ClassicIntent` binds lasting classic facts through
`SHA256("stellar-agent-wallet/classic-intent/v1" || canonical_bytes)`.
The label and canonical bytes have no outer length prefixes.
The canonical layout encodes the base, then the payload, in declaration order:

- Base: CAIP-2 chain string, source G strkey, BLAKE3 policy digest, fee bound, memo.
- Pay (0): destination G or M strkey, asset, amount.
- CreateAccount (1): destination G strkey, starting balance.
- Trustline (2): issuer G strkey, code, limit.
- Claim (3): lowercase hexadecimal XDR balance id, asset, amount, claimant G strkey.
- ContractPay (4): destination C strkey, classic asset, amount, optional explicit inclusion bid.
- Asset: Native (0), or Issued (1) followed by code and issuer.
- Memo: None (0), Text (1), Id (2), Hash (3), Return (4), followed by each variant's value.

Enum tags occupy one byte. Integers occupy eight big-endian bytes.
Signed integers use two's complement; the u32 fee bound and explicit bid are zero-extended.
UTF-8 strings and byte arrays carry a u32 big-endian byte length and their bytes.
An option carries tag 0 for absence, or tag 1 and its value.
The balance id has 72 lowercase hexadecimal characters, with XDR discriminator zero.
The claimant equals the effective source. Amounts are positive; starting balances and limits are nonnegative.
A zero limit removes a trustline; `i64::MAX` means unlimited.
Memo text has at most 28 UTF-8 bytes. Strkeys re-encode to their exact input text.
Pay, contract pay, and account creation map to `ApprovedKind::Payment`; trustline and claim map to their own approval kinds.
The intent's `claim_value_leg` method builds an inbound claim leg with the claim's asset and amount.
An asset allowlist checks a leg that carries an asset.
The CLI and MCP claim gates evaluate a claim leg without an asset, so the allowlist skips it.
Debit caps exclude a claim leg.
`IntentView` shows the fee bound, typed memo, short policy digest, and operation facts.
JSON uses snake_case variant tags, 64 lowercase hex characters for the policy digest and memo hashes, and decimal strings for amounts, limits, the fee bound, and memo ids.

A matching grant names the current install identity, package version and package shasum. It requires a version 3 HMAC that verifies under the profile's attestation key and profile/chain binding. It must be unexpired, with a lifetime of at most 30 days, and issued no later than the current time and at or after the second following the current installation. An invalid install time honors no grant. Consent issued in the install second re-prompts once. A forged or edited grant suppresses nothing.

A `sign-payment` grant destination is a canonical, checksum-valid G, M, or C address. `payment_accounts::PaymentAccount` parses G and M; the SAC contract parser checks C. Construction, deserialization, store insertion, and the pending request's invariants refuse W and noncanonical spellings. A G grant covers its account and every M address of that account, which credit the same balance. An M grant covers only its complete M address, so another ID or the base account re-prompts. A C grant covers only that C address. G grants never cover C. Other capabilities compare the destination text exactly; `sign-rule-create` keeps its smart-account C-strkey. Coverage never rewrites a grant, and the attestation binds the stored destination bytes: an M grant and its base G grant have different digests.

At construction, strict deserialization, and store insertion, a `PaymentSimulated` entry's `summary_to` must be a canonical C contract with `sac_payment_context`, or a canonical G account or M address without it. Existing checksum-valid G records load without changing their destination or attestation bytes.

A stored record loads by the shape of its destination, and every use checks the canonical form. A stored grant loads whatever its destination text. A stored payment summary loads with the G or C shape `^[GC][A-Z2-7]{55}$` or the M shape `^M[A-Z2-7]{68}$`. A stored `sign-payment` request also admits the C shape. Any other destination text fails the whole file. A record whose destination fails the canonical check is an ordinary record. It is listed, found, rejected, revoked, expired, pruned, collected, and counted like any other, and outbox-loss recovery revokes it. A `sign-payment` grant with such a destination covers no destination. A `sign-payment` request with one shows as an inconsistent view. A payment's consent view and digest come from its envelope, so rejection and revocation work on every surface. Attestation, consumption before a send, the mainnet witness, and the commit gate refuse such a payment with `approval.entry_inconsistent` and change no stored state. The receipt repair after a send records the consumption without reading the destination.

Consent views carry complete validated destinations. The payment view decodes `to` from the stored envelope, so a stored summary cannot change it. The `ToolsetFirstInvokeGate` view adds `destination` from the validated stored terms and keeps `destination_redacted` for diagnostics.

The first-invoke grant suppresses only its re-prompt. A toolset-routed payment needs a per-action `PaymentSimulated` approval when the routed payment rule or the outer toolset rule requires approval. That approval binds the executed envelope through `envelope_sha256`; on a protected payment's canonical record it binds the stored intent digest. A composed `Allow` submits under a current grant without another approval.

### Payment approval recovery

The approval file optionally stores `payment_recovery` beside its pending array.
Each binding names a profile, chain, verified policy digest and sequence, exact
envelope-text subject, explicit version-1 protection setting, and optional retained operation ID. It keeps the original
nonce, creation time, expiry, retention end, and terminal disposition.

`PaymentRecoveryContext` requires the stored profile's derived requirements.
Its chain must match those requirements before lookup or insertion.
Protected profiles require an operation and a waiting end at least as late as
the signed expiry. Standard testnet may retain an operation too.
Without an operation, retention equals the signed expiry.
Retry validation checks incoming profile, policy sequence and interval before
lookup. A changed setting for the same identity refuses before expiry writes.

Published Direct and Toolset payments look up the exact binding before building,
opening a durable approval, or reserving evidence. A live match supplies its
original payload, nonce, and clocks. A matching terminal, elapsed, or inconsistent
binding refuses without an expiry write. Only absence permits a fresh candidate.
The inbox lock drops before record opening. Admission binds only a fresh entry,
after reservation, and rereads a retained entry through the shared validator.

The existing sidecar lock covers lookup and insertion. Both sections share the
synced temporary file and atomic replacement. Operation maintenance completes
before the approval store opens. No network call, signing key read, or operation
write runs under the approval lock.
Producer cleanup preserves every recovery-bound nonce, including terminal or
payload-inconsistent bindings. The read-only binding query grants no reuse authority.
After selecting a durable winner, producers compare any retained binding's
profile, chain, operation and approval subject before observing expiry.
Bindings without an operation compare the other three fields. This read-only
check selects no entry and leaves policy metadata to existing recovery checks.

Opening the store and selecting payment recovery refuse malformed bindings
and duplicate keys or nonces. Selection validates this metadata before lookup.
Each binding's creation time, expiry, and subject are checked against its
payload at use, so a broken link refuses only its own payment.

Unpublished recovery lookup precedes pruning and insertion capacity checks.
Unpublished recovery treats a binding past retention as absent and prunes it
on the next insertion.
Published selection refuses a matching elapsed binding while it remains stored.
Consumed payloads require independent durable evidence for collection. A
retained terminal binding refuses replacement even after its payload is
collected. Proof consumers check recorded
terminal state without writing; clock expiry still needs its ordinary interval
check. Receipts and the authorization ledger enforce single use.

Files without a recovery section still load, and unindexed entries gain no
guessed policy binding. Unversioned mainnet bindings with an operation normalize
to protected mainnet; unversioned testnet bindings without one normalize to standard.
Other legacy shapes, partial provenance and unsupported versions refuse.
Duplicate identity excludes protection and version, including mixed encodings.
Opening and read-only checks leave file bytes unchanged. The next ordinary write
stores normalized provenance without resetting terminal disposition or consent.
Both attestation writers check the payload link before persisting clock expiry.
The metadata does not authenticate consent. Recovery-aware older readers reject
the new fields inside the recovery key. Older executables without recovery support
may erase the section, so mixed-version writers cannot guarantee recovery.

## Audit hash-chain

The audit log is a per-profile append-only JSONL file (`${XDG_DATA_HOME:-$HOME/.local/share}/stellar-agent/audit/<profile>.jsonl` on Linux; `~/Library/Application Support/Soneso.stellar-agent/audit/<profile>.jsonl` on macOS; `%LOCALAPPDATA%\Soneso\stellar-agent\data\audit\<profile>.jsonl` on Windows; see `stellar_agent_core::profile::schema::canonical_data_root` for the derivation). The entry schema and canonical-JSON rules live in `crates/stellar-agent-core/src/audit_log/entry.rs`; the chain primitives in `audit_log/chain.rs`; verification in `audit_log/verify.rs`.

### Per-entry hash

```text
current_entry_hash = SHA-256(canonical_json_body(entry) || decode_hash(previous_entry_hash))
```

`canonical_json_body` is `serde_json` output with fields in struct-declaration order, `previous_entry_hash` set to `""` (never JSON `null`), and `entry_tag` omitted. Leaving out `entry_tag` keeps an entry's hash unchanged with or without a tag. `decode_hash` decodes the `sha256:<hex>` predecessor string into 32 raw bytes before concatenation. Hashes are stored as `sha256:<hex>` strings.

### Genesis and rotation handoff

The very first file's first entry chains off `ZERO_BLOCK_HASH`, which is `SHA-256([0u8; 32])`, `sha256:66687aadf862bd776c8fc18b8e9f8e20089714856ee233b3902a591d0d5f2925`. The zero-block hash is used only for that one entry.

On rotation, the outgoing file's last entry is an `AuditRotationHandoff { next_file_name }`. The next file's first entry chains off that handoff entry's hash, not the zero-block hash, bridging the chain across files. The `next_file_name` records the rotated archive name of the file the handoff is written into, binding the rotation to a specific filename.

### Writer lock and reader concurrency

The writer's mutual exclusion lives on a sidecar lock file (`<log>.lock`), never on the log file itself. `AuditWriter::open` acquires an exclusive OS lock on the sidecar before touching the log. It holds it for the writer's whole life (including across rotation, whose archive rename and exclusive create rely on it). The OS releases it on drop or process death. The log file carries no OS lock on any platform, so readers (`audit verify`, the `find_*` scans) never contend with a live writer. This is load-bearing on Windows, where an exclusive file lock is enforced against reads through every other handle. The writer keeps a single handle for every read and write of the active log as a consistency invariant.

Readers can observe two transient states: a torn last line during an in-flight append (reported as a parse error on that entry, exactly as a genuine truncation would be). The other state is a briefly absent active file between rotation's rename and create. For the latter, readers and `verify_log` re-scan within a small bounded window, gated on the sidecar lock being observably held by a live writer. An unheld lock reports the gap immediately. The tolerance can only delay, never suppress, a `RotationGap`, chain-break, or HMAC failure. The lock-liveness probe momentarily acquires the sidecar lock, so `verify` may create the `.lock` file. In a microsecond window, it can surface spurious contention to a concurrently STARTING writer; this fails closed and is retryable. Verification of a copied-off audit directory is therefore not strictly side-effect-free on that anomalous path.

The audit outbox admits at most 64 queued rows. A queued row counts until a drain clears it, and a full outbox refuses with `audit.outbox_full`. No queued row is ever evicted. Each queued row is measured as a keyed writer appends it, entry tag included. A row over the 1 MiB writer cap refuses with `audit.outbox_row_too_large`. Both refusals come before the approval storage. Neither appends the candidate row or stores its consent, and every admitted row fits the writer's byte cap.

The reset ceremony also requires this lifetime writer lock. A second session
refuses before taking the window lock; stop the MCP server before reset.
See [Two sessions on one profile](#two-sessions-on-one-profile) for the contention
codes and the tests that pin each property.

An ordinary keyed writer verifies the whole retained history after open-time
repairs and at every keyed acquisition, under its mutex. The walk opens archives
read-only and bounds the active file at the writer's verified tip.
It checks every chain, bridge, root tag, entry tag and authenticated prune seed.
Failure refuses value-moving verbs with the detail sub-code `audit.history_unverified` under `audit.chain_key_unavailable`.
The operator key-rotation recovery open checks the anchor.
With an old key, the command verifies the chains, bridges, retained seed and
entry tags before replacing the key; a first mint has no old key and skips
this check, while its open still replays the active file.
It permits root and marker tags to be re-signed and cannot provide mainnet
readiness facts. Carrier binding and outbox-loss acknowledgement check chains
and entry tags while root and marker tags await re-signing.

### Per-file root HMAC sidecar

Under keyed operation, each log file gets a `<file>.root_hmac` sidecar holding an HMAC-SHA256 tag (`sha256:<hex>`) over the chain root, keyed by the profile's `audit_log_hash_chain_key_id`. Unkeyed writers write neither the sidecar nor entry tags; adoption signs an active file's root on the first keyed open. `sign_chain_root` mints it; `verify_chain_root` checks it with a constant-time comparison (`subtle::ConstantTimeEq`) against the supplied key. On rotation, the sidecar is renamed before the log file, and renamed back when the rename of the log file fails.

### What `audit verify` checks

Profile verification checks the chain and HMAC sidecars before anchor agreement.
The missing-anchor check takes precedence after an unkeyed chain walk when prior anchoring evidence requires it.

`verify_log(log_path, hmac_key)` collects the file chain (rotated siblings oldest-first by filename, then the active file) and walks it. The walk, the writer's replay, and the readers parse a row with one function. A row line is the entry's JSON text and `\n`, with a timestamp of the writer's form. Whitespace around the JSON, or `\r\n` as the line end, is `ParseError`. A line of ASCII whitespace is blank, and all of them skip it. Per file the walk enforces:

1. Each entry's `previous_entry_hash` equals the recomputed hash of the prior entry's canonical body; a mismatch is `ChainBroken`.
2. The first entry of each non-first file chains off the preceding file's last entry (the cross-file bridge).
3. Each rotated file's `AuditRotationHandoff.next_file_name` matches that file's actual basename, defeating file-substitution attacks; a mismatch, a missing handoff in a rotated file, an entry after the last handoff, or a handoff appearing in the active file is `RotationGap` / `ChainBroken`.
4. When `hmac_key` is supplied, each non-empty file's `.root_hmac` sidecar verifies on its first entry; a wrong tag is `HmacMismatch` and a missing sidecar is `HmacSidecarMissing`. Empty or whitespace-only files skip sidecar verification and still report `hmac_verified = true`. The sidecar covers that first entry only, never a later one.
5. When an anchor is supplied, the anchored entry is intact and ends at the anchored offset, the anchored count of entries leads to it, and the active file ends at or past it; anything else is `TipAnchorMismatch`. Growth past the anchor is accepted by the anchor rule; once entry tags are in force, the tag walk of item 6 decides whether those entries are authentic. The CLI supplies an anchor only when `--profile` is given AND the positional path is the log that profile configures, since the anchor names a path; every other case reports `anchor.status = "not_checked"` with the reason and verifies the chain alone.
6. When `hmac_key` is supplied, the walk checks every entry's `entry_tag` under the key derived from it, HMAC-SHA256(audit key, `stellar-agent-audit-entry-key:v1`). A tag is `sha256:` and the hex HMAC-SHA256, under that key, of `stellar-agent-audit-entry:v1` and the entry's 32 raw hash bytes; it sits outside the hashed body. Tags are in force from the first `audit_entry_tags_started` or `audit_entry_tags_rekeyed` row with a valid tag, and from any rotation handoff carrying `entry_tags: true`; when the walk's first file chains from such a handoff, from the start of the walk. A keyed start with a valid tag clears any earlier failure and becomes the reported boundary. Past it, a run of entries with a missing or mismatched tag is closed by the next valid entry and fails the walk with `EntryTagInvalid`, naming the run's first line and `missing` or `mismatch`; an `audit_entries_quarantined` row with a valid tag clears a run in its own file that starts within the count of rows directly before it. The result reports `entry_tags_verified` and `entry_tags_boundary`. Without a key no tag is checked.

Before the walk, the rule the prune applies too picks the first file's seed:
the zero seed without `<log>.pruned`, and otherwise the seed the marker records
for that file as its `oldest` or `previous` boundary. A marker that names
neither fails with `audit.chain_broken`, reason
`prune_marker_names_neither_boundary`, at line 1 of that file. With a key, a
null or wrong tag refuses with `audit.hmac_mismatch`. A malformed marker
refuses with `audit.parse_error`. Without a key the seed is unauthenticated. A
nonzero seed adds `pruned_prefix`, naming the first file and the count of
pruned archives. Later files chain from the walk's computed tip. A deletion
beyond the marker or an interior edit still breaks verification.

The writer prunes after the new active file exists, so a prune never fails the
rotation. It deletes only archives of one fully validated chain that ends at
the archive just rotated. Before any deletion it replays every archive from the
oldest to that one. The oldest archive's first entry must chain from the seed
the marker records for it, or from the zero seed when no marker exists, so the
start of the retained history is authenticated the same way verification
authenticates it. A log whose oldest archives or marker were removed outside
the prune stalls every prune until the operator recovers it
([audit-log recovery, section 11](audit-log-recovery.md#11-retained-history-without-an-authenticated-start)).
Each archive must open as a regular file without following a symlink or waiting
on a FIFO, and stay within a read budget: 1 MiB per line and the rotation
threshold plus 2 MiB per archive. Every entry must chain from the one before
it, each archive's first entry from its predecessor's handoff, and each archive
must end on a handoff naming it. A keyed writer also requires each archive's
first entry to carry a chain-root tag that verifies under its key. The links
bind the entries into one sequence, and the tags bind where that sequence
divides into files: an archive split at a handoff inside it still links, but
the part after the split carries no valid tag and stops the prune. The writer
writes no such archive, because a handoff is always the last entry of its file.
An unkeyed writer checks the links only. The just-rotated archive is checked
against the seed and handoff the writer holds in memory, never against what its
file states. The writer names each archive so it sorts after every existing
archive of the log: the current millisecond when that sorts after the newest
archive, and otherwise the newest archive's timestamp with the next six-digit
counter. The name order the prune, the open, and verification read is therefore
the creation order, also across a clock set back. A sibling placed under a name
that sorts after every archive precedes the next archive and stalls the prune
until it is removed. A copy of an archive already pruned, planted back with its
tag, carries that archive's own name, sorts oldest, and is deleted first or
stops the prune at the marker. The writer syncs the marker before removing each
archive and its sidecar. The prune trusts the proof it just made and does not
recheck a file between the proof and its deletion; a concurrent writer of the
audit directory is outside its guarantee. The `previous` seed lets verification
walk an archive whose removal fails or is interrupted. Key rotation re-signs
the marker as well as the root sidecars.

The read budget holds every archive the writer produces. A file without an
entry never rotates, whatever its size, because its first row carries the chain
root. An append whose
serialized row, newline included, exceeds 1 MiB refuses with
`audit.row_too_large` and never writes the row. A supplied entry is measured
before the append's checks, drain, or rotation, so the file, the chain, the
anchor, and the audit directory stay unchanged. A row the append builds itself
exists only after the rotation the file was due for, which can precede the
refusal. The writer ends each archive on its rotation handoff. A rotation
whose renames fail leaves its handoff pending. Every path that takes up a file
ending on a handoff naming a rotated sibling holds it as pending: the open, an
acquisition that replays bytes past the anchor, such as a handoff whose fsync
failed, and `audit reanchor`. A writer without an anchor whose handoff write,
flush, or fsync fails replays the file past its last entry before its next
append, the same way. An anchored writer adopts it in the anchor check of its
next acquisition; an append without that check refuses with
`audit.tip_anchor_mismatch` and latches. The next append of any row, including
the adoption row and the repair rows, first renames the file under that
handoff's archive name and appends no second handoff, so no row follows a
handoff and retries never grow an archive. A keyed open or acquisition finishes
that rename before it verifies the retained history. Until then `audit verify`
reports reason `rotation_handoff_in_active_file`.
A rename never replaces an existing file: a rotation whose archive name, or its
sidecar's name, is taken refuses with `audit.rotation_bridge_unusable`, and so
does an open whose active file ends on a handoff naming an existing file.
A rotation that finds no name after the newest archive refuses with the same
code and writes nothing. The check runs right before the renames; a concurrent
writer of the audit directory is outside its guarantee.

A keyed writer writes a file's chain-root tag after its first entry is durable
and replaces the sidecar atomically through a temp file and a rename. A crash
between the two leaves a file with entries and no tag. A keyed open writes the
missing tag after its anchor check proves the file is what the writer's
lineage wrote: a replay from byte 0 yields exactly the anchored entry count,
the last of those entries ends at the anchored offset, and its hash is the
anchored tip. An anchored file that fails the proof refuses at open with
`audit.tip_anchor_mismatch`. The tag binds where the file starts, so it is
written only when the first entry starts at byte 0; the writer writes no blank
lines or indentation. Adoption signs the active root of an unkeyed file at
byte 0. A keyed open without an anchor store writes no tag. `audit reanchor`
writes it after its anchor move, as the operator's acknowledgement of the file
as it stands. Both run before any append can rotate the file. A file that an
unkeyed writer both starts and rotates carries no tag and stalls a keyed prune
until `profile rotate-audit-key` re-signs it.

A planted, edited, split, unreadable, or oversized file in the counted range,
from the oldest archive to the one just rotated, stalls pruning until it is
removed, and so does an archive whose tag is missing or does not verify under
a keyed writer's key. The prune also stops on a marker that does not
parse, exceeds 16 KiB, does not authenticate under the writer's key, or names
neither boundary, a failed marker write, or a failed removal. Every stop logs a
warning naming the file and the cause, and keeps the excess archives. Past 21
rotated files, `audit verify` refuses with `audit.too_many_rotated_files`, and
a writer open carries that code as its detail sub-code.

The `EventKind` match in the verifier is exhaustive with no wildcard arm, so adding an event variant forces a compile error until the verifier is updated.

A backward timestamp jump larger than `BACKWARD_TS_WARN_THRESHOLD_MS` (60000 ms) is reported as a warning, not a failure, because NTP corrections can move wall-clock time backward.

Receipt-clear lookups visit retained files newest first and stop after the
first file with a matching row. The settlement lookup answers from the
writer's settlement index, which the same walk builds. Each visited file's
in-file chain is verified, and in a log with no archives the first row must
chain from the zero hash. The eleventh rotation deletes the oldest archive.
Callers hold the writer guard during settlement and clear lookups. Accounting
delivery retains it through append and acknowledgement. Writer-managed history
holds at most eleven files of about 10 MiB each when pruning succeeds. A prune
that stops leaves excess archives, for the causes listed above.
Each walk parses JSON and computes SHA-256 once per row visited. The
accounting-expiry lookup stops at the first file holding its decision
identifier and visits every retained file only when none matches.

The settlement index records the latest pending, submitted, or failed row of
each envelope hash. Let F be the active file plus every retained archive.
Every settlement lookup lists the directory, with the walk's rotation-window
retries, and compares the listing and the writer's tip with the index:

- With a complete index and both unchanged, fresh or settled bytes read no
  row file. An owed hash reads one file and parses its one pending row.
- A first lookup, or one after the index is discarded, walks at most F files
  newest first. It stops at the first file with a match and keeps the files
  it read; only a walk through all F files completes the index.
- Memory holds one entry per distinct hash with a match, plus one path per
  listed file.
- Each answer is given under the index lock. Under that lock the lookup opens
  the active file. A file that fails to open, is not the file the writer
  holds, or is shorter than its verified tip discards the index. The lookup
  then refuses through the walk with the walk's error.

Receipt-clear lookups and the settled-row lookup use no index. Each call walks
the bounded files newest first, so it reads up to F files.

A keyed writer with an anchor store builds the complete index from the
verification walk of each acquisition and tip verification. Those walks still
read all F files, so they stay proportional to the retained history. A failed
walk leaves no index.
Committed appends, rotations, and prunes of the holding writer update the
index. Any other listing or tip change, a quarantine row, or a pending row
that fails to read back discards it. An obligation in the oldest retained
archive keeps answering until the writer prunes that archive. Content edits
under unchanged names are refused by the next keyed acquisition.

For an ordinary testnet target, `tx status` and `stellar_transaction_status` acquire the writer
only to deliver an unacknowledged accounting event. On mainnet and for a protected
testnet target, status attempts writer acquisition even when no recovery decision
or committed receipt repair is owed. The accounting drain projects an acknowledged
expiry without the writer; mainnet and protected testnet status still attempt writer acquisition.
A writer refusal logs at WARN and leaves unacknowledged events owed.
When the writer cannot be acquired
or the retained history does not verify, both still render their answer. For mainnet attempts and testnet attempts opened under protection,
recovery then stops and status reports `chain_status: UNKNOWN` without a checked decision.
With `settle == true`, `recovery.refusal.code` names the writer refusal, such as
`audit.chain_key_unavailable` for a writer another process holds.
With `settle == false`, refused acquisition during receipt repair leaves `recovery.refusal` null.
`record.reservation_open` is true only when a retained reservation matches the
receipt.
With a receipt and no remaining hold, it is false.
Without a receipt, the CLI omits `record` and MCP returns `record: null`.
Where the profile has an audit writer, `tx receipt clear` keeps the receipt
when writer acquisition or history verification fails.
A broken chain detected during acquisition returns `audit.chain_key_unavailable`;
verification after acquisition returns the verifier's code, such as `audit.chain_broken`.

### Keyring-held tip anchor

The chain walk and the per-file root signature both verify a prefix. An older copy of the active log, or a truncated one, satisfies them. The tip anchor closes that gap by holding the tip's coordinates outside the file.

The anchor, the re-anchor counter, and the audit binding live in the keyring, outside the log file. Anyone who can restore the keyring's own storage together with the log can restore an older state. With a headless keyring backend these entries are kept in a file on the same host. Anyone who can write that file can restore older entries or delete one, which needs no key material. A deleted binding is recorded again from the profile file at the next keyed use. A deleted anchor is refused while a fact outside it shows it was written; see **Missing anchor** below. A restored older copy of the whole headless store, together with a truncated log, agrees with that log, which is why mainnet readiness refuses a headless backend; see [Mainnet](#mainnet).

For each log PATH the keyring holds `<entry count>:<tip hash hex>:<end offset>`. These are the number of entries in the active file, the SHA-256 entry hash of its last entry, and the byte offset just past that entry. The writer advances all three inside `write_entry`, after the entry's `sync_data` and the in-memory tip update, under the sidecar lock the writer already holds. The advance retries once immediately under the sidecar lock. It remains best-effort: the row is already durable. A second failure latches the owed repair and retains its coordinates, including a rotation handoff's coordinates.

Plain appends retry a behind anchor before rotation and still write their rows during an outage. `require_anchor_current()` retries and refuses with `audit.tip_anchor_unavailable` while repair fails. Cached acquisition repairs after checking file identity and before reconciling the stored anchor.

A submission recorded through the pending row, the window-state reset, and
an x402 payment check the anchor before and after their pre-action row. They
refuse before send or wipe while the tip anchor cannot be written. MPP's
charge row keeps its best-effort anchor flow. On standard testnet, an x402 refusal keeps
the spend admitted before the gate. The audit gate checks the anchor before and
after the authorization row. On mainnet, this gate precedes intent consumption
and signed re-simulation.

A failed row settles every pending row with the same envelope hash. For an
unexposed anchor refusal, the recorder attempts to close the row after the reservation's
duplicate check under the window lock passes or, without window entries, after
the receipt gate records a new receipt. A resend that the duplicate check
refuses leaves its row open for the original submission's settlement. For an
unexposed reservation error other than the duplicate refusal, the recorder
also attempts to close the row. That error can precede the duplicate decision, so it
does not prove exclusive ownership of the hash. A reservation persisted before
the error counts through its accounting horizon when it has an execution bound.
Without one, it stands until an operator clears it. Without current window
entries, a reservation from an earlier stateful policy can also remain.
A closing row can settle that submission too.

For an unexposed submission, a pending-row anchor refusal before receipt
claiming writes no receipt and no row.
After the row, the check under the writer guard can refuse with
`submission.record_unavailable`, naming `audit.tip_anchor_unavailable`.
Unexposed cleanup attempts reservation release, a `value_action_failed` row
and receipt removal, each best-effort and logged.
For an exposed intent, receipt claiming precedes the first anchor check and
writes the receipt as submitted.
An anchor refusal retains existing records and attempts reservation recording
and approval consumption. No send starts.

These checks apply at writer open and again on every keyed acquisition by the
writer registry. The registry caches one writer per profile for the process
lifetime, so checking only at open would miss a file replaced underneath a live
writer. Acceptance consent seeding uses a fresh unregistered keyed writer with
enforced keyring binding, requires its tip anchor, initializes authenticated
consent evidence and releases the writer before another acquisition:

| Observed | Verdict |
| --- | --- |
| The file at the path is not the file this writer's handle holds | `audit.tip_anchor_mismatch`; refuse, and drop the cached writer. See **File identity** below |
| File length equals the anchored offset and the entry ending there hashes to the anchored tip | Current; accept |
| File length exceeds the anchored offset, anchored entry intact, entry tags not yet in force | Accept, replay the appended tail, re-anchor on the new tip. A keyed writer then appends `audit_entry_tags_started`, counting the tail it absorbed once in `absorbed_count` |
| File length exceeds the anchored offset, anchored entry intact, entry tags in force | Accept only when every entry of the tail carries a valid tag under the writer's key; otherwise `audit.tip_anchor_mismatch` with reason `unauthenticated_tail` |
| File length exceeds the anchored offset, anchored entry absent | `audit.tip_anchor_mismatch`; refuse. A longer internally consistent chain that does not contain the anchored entry is a substitution. It passes the chain walk exactly as an honest log does |
| The anchored tip is the newest archive's rotation handoff | Accept: the anchor names the generation this file succeeded. Re-derive from the file, which must chain from that handoff |
| File length below the anchored offset, or the entry at the anchored offset is not the anchored one | `audit.tip_anchor_mismatch`; refuse |
| No anchor, and a recorded audit binding, a chain-root sidecar, or an anchoring row or entry tag in the file shows one was written | `audit.tip_anchor_missing`; refuse. See **Missing anchor** below |
| No anchor, file has entries, chain verifies, none of that evidence | Adopt the current tip, write the anchor, append `audit_tip_anchored { reason: adopted }` |
| No anchor, file empty, no chain-root sidecar | Store nothing and write no row; the first append writes the first anchor |
| No anchor, chain broken | Refuse |

Unkeyed writers receive no anchor handle. The zero-config and read-only
smart-account paths use them when the profile's audit key does not load. They
append only to zero-config logs that show no keying: no tags in force, tagged
row, chain-root sidecar, or anchoring row.

An unkeyed open of a log that shows any of these refuses with
`audit.chain_key_unavailable`. An open with an anchor store but no key refuses
a log with tags in force or a tagged row. The CLI startup advisory scans
without a writer. A finding acquires the profile's keyed writer to append a
`sa_verifier_allowlist_advisory` row. Its unkeyed fallback applies only to a
persisted profile whose audit key does not load and whose log shows no keying.

The ahead-of-anchor case is the ordinary one for appends without an anchor.

The crash window between an entry's `fsync` and the anchor write also leaves
the log ahead of its anchor. Adoption needs no operator action for a log that
nothing shows was anchored, such as one written only by unkeyed writers on the
zero-config quickstart. A log with keyed history first needs
`stellar-agent audit bind-carriers --profile <NAME>` with every wallet process
stopped.

**Missing anchor.** An absent anchor is adopted only when nothing shows one was written. Three facts outlive a deleted anchor and show it: an audit binding recorded for the profile before this use, a chain-root sidecar beside the active file, and an anchoring row or a sign of entry tags in it. The third fact is an `audit_tip_anchored` row of any reason, an entry-tag row, a row that carries an `entry_tag`, or `entry_tags: true` on the rotation handoff the file chains from. The entry-tag rows are `audit_entry_tags_started`, `audit_entry_tags_rekeyed`, and `audit_entries_quarantined`. For an empty active file only the sidecar counts, since a rotation renames the sidecar with its archive and an empty file with one was truncated. With any of them the writer refuses with `audit.tip_anchor_missing`, naming the fact, and writes neither an anchor nor a row; the cached-writer check refuses the same way. Without the check, deleting the anchor and truncating the log would be adopted as a fresh log and the removed rows would leave no trace. A keyed use records an absent binding only after the audit key has loaded and passed the owner-key check, so a binding is never recorded for a profile with no key. `profile rotate-audit-key` minting a profile's first key treats a recorded binding as no evidence, since no keyed use of that log could have happened, and records an absent binding only after its writer opens. A log a keyed writer wrote with no anchor store carries a sidecar and is refused too. The way out is `audit reanchor --acknowledge-rollback`, whose `rollback_acknowledged` row is the permanent record. `audit verify --profile` applies the same rule to the profile's own log after the walk and fails with `audit.tip_anchor_missing`, its message saying `anchor: missing`. A keyed access on an empty log records the binding without writing an anchor; when only unkeyed writers append after it, the next keyed open reads the binding as evidence and refuses until the repair.

**Only a file with entries is ever anchored.** There is no anchor value meaning "this file is empty". Offset 0 is a prefix of every file. Such a value would classify every file at the path as ahead of it. A rollback (including a restore of the whole audit directory to an earlier snapshot) would be absorbed rather than refused. An absent anchor says the same thing honestly, and the adoption rule already covers it. A stored zero entry count is rejected on read rather than treated as "nothing anchored", so a corrupted value cannot disarm the guard.

**Rotation.** The anchor is advanced onto the outgoing file's handoff entry before the renames and is then left there. The file the rotation creates has no entry of its own to name, so it inherits nothing: until its first append the anchor still names the previous generation, and the rollback guard is armed on that value throughout.

That state is recognized rather than guessed. An anchor whose tip hash equals the newest archive's last entry, which `initial_chain_seed` already reads and already requires to be a rotation handoff naming that archive, describes the generation this file succeeded. Only the rotation itself writes that value. An attacker who appends a handoff to a copy of the log produces a new tip hash the anchor does not name. So the match cannot be manufactured from filesystem access. On the match the anchor is re-derived from the file at the path, which must chain from that handoff or the replay refuses. Restoring the pre-rotation directory state, or an older archive-and-active pair, therefore refuses: neither contains an archive whose handoff is the anchored one. The check runs before the length comparison, because such an anchor's count and offset describe the archive and comparing them against the file now at the path is meaningless in either direction.

**Anchored offset.** The offset is read from the file after the entry's `sync_data`, not computed as "previous offset plus bytes written". Every reader here tolerates blank lines between entries and at end of file, so a log that picked any up outside this writer has more bytes than the writer accounted for; an arithmetic offset would then name a position inside an entry and the next open would report a rollback on an untouched log. `O_APPEND` plus the exclusive lock make end of file the entry's end, which is where the reader's replay ends too.

**File identity.** Every read the anchor check makes except this one goes through the writer's single handle, which is the right source for the bytes it will append after. The file at the PATH is a different question. A `mv` over the log leaves the handle on the previous, now unnamed file, whose tail is exactly the anchored one. So every content comparison passes while the appends land where nothing can read them and the log an operator sees stays behind the anchor. The check therefore resolves the file at the path and compares its identity against the handle. Identity is device and inode on Unix, volume serial and file index on Windows, both through `same-file`. The check reads the length through the path rather than the handle. A mismatch, and a path holding no file at all, refuse under `audit.tip_anchor_mismatch`, and the refusal's detail names the log as replaced underneath the writer rather than as shorter than the anchor. The replacement is never adopted.

**The append is checked too.** A caller acquires the writer, signs, submits, and appends afterward, so acquisition alone leaves that span uncovered. Every anchored append checks four shapes of divergence: replacement, truncation, growth, and a same-length overwrite. It compares file identity, requires the length to equal the writer's last append or replay length, and hashes the entry at its cached tip offset. A replay includes tolerated trailing blank lines in that length; the anchor still names the last entry. Extra complete rows, torn prefixes, and bytes left after a failed sync all refuse before the next append. Each shape uses `audit.tip_anchor_mismatch` with its own reason. The cost is one identity comparison, one `stat`, and one entry read plus hash per row, with no keyring round trip. Open and keyed acquisition still accept an intact tail ahead of the anchor, because anchor writes are best-effort.

A refused append is durable, not merely in-process. The action the row was going to prove has already committed. A refusal that lived only in the writer's memory would be erased by a restart. The file at the path (an attacker's byte-identical copy included) would satisfy the anchor again. The writer therefore anchors the row it was owed: entry count plus one, the hash that row would have carried, and the offset it would have ended at. No file at that path holds that row. So every later open refuses until an operator runs `audit reanchor --acknowledge-rollback`. Its row records the superseded anchor permanently. The anchor stands one entry ahead of the writer's last committed row, and a row that a failed write left in the log can make the two counts equal. The anchor write is best-effort like every other. If the keyring rejects it, the refusal still stands for this writer and for every caller still holding it. The next refused append retries it. That refusal does not survive the process.

The writer is also latched: every later acquisition and every later append through that instance refuses, whatever the path holds afterward. Its caller has already been told the append failed. A file that looks right again would only hide that. A writer's own rotation is not a divergence. The check precedes the rotation decision, and `finish_rotation` puts the handle on the file it created at the path before anything checks again. A rotation that could not create the new active file reports `audit.partial_rotation` with the kind of the I/O failure. That writer refuses until its process ends, and the next open creates the file.

The registry evicts a writer that fails the check. The entry is kept as a tombstone rather than removed, because the evicted writer holds the sidecar lock until its last holder drops it and a fresh open in that window would report `audit.writer_locked` and name the wrong remedy; while a holder remains the tombstone answers the replacement, and once the writer is unreferenced the next acquisition opens what is at the path and checks it against the anchor on its own terms.

**Scope.** The anchor names one path inside one profile's keyring namespace. Its keyring service is the profile's own audit service. Its account is `<audit key account>-tip-<first 16 hex of SHA-256 of the lexically normalized path>`. A different `audit_log_path` or audit key therefore has an anchor coordinate of its own. The audit binding guards that change; see **Audit binding** below. Normalization is lexical, never `canonicalize`, because the coordinate must be derivable before the log file exists; paths differing only by `.` or `..` share an anchor, paths differing through a symlink do not. Two profiles pointed at ONE log path do not share an anchor. Each holds its own under its own service. Each advances only on its own appends. A rollback to the lagging one is absorbed there and refused by the other. That configuration is unsupported; `profile show` on each profile is what reveals it.

**Keyed opens always carry the anchor.** A keyed writer tags every row it appends, its rotation handoffs included; a handoff written while tags are in force carries `entry_tags: true`, which sits inside the hashed body. A keyed writer's rows are the ones `audit verify` covers and the ones worth removing, so a keyed open that did not advance the anchor would leave its rows unguarded. The registry's keyed entry point and the writer constructor both take a type that pairs the chain-root key with the anchor store and cannot be built without both, and one helper in the network crate produces the pair from the profile's audit keyring coordinate. The unkeyed entry point takes neither, and the anchored constructor the rotation verb uses takes the store as a required argument with the key optional, since a profile that has not minted a chain-root key yet still anchors. There is no way, at either level, to present a key without a handle.

**Residual: the replacement between the append's check and its write syscall.** The append checks the four shapes above and then issues the write; a replacement landing between the two still lands the row in the file that was displaced. The window is those adjacent syscalls rather than the whole sign-and-submit span, and closing it entirely would need the write and the proof to be one operation, which no filesystem offers. Detection is unaffected: the append advances the anchor to describe the displaced file. So the next acquisition refuses and every one after it refuses the file at the path as shorter than the anchor, until `audit reanchor`. Nothing is laundered: a file at the path that satisfied the advanced anchor would have to contain the very row being removed.

**Residual: the best-effort append window.** A row whose anchor write fails twice remains durable and unanchored until a successful retry or keyed acquisition. The latch lives only in memory. After process exit, rollback to the previous anchor silently loses that tail. A submission recorded through the pending row, the window-state reset, and an x402 payment never proceed while repair is owed. MPP's charge row and unkeyed writers remain outside this rule.

The residual has two shapes, and they are not equally weak. Stated precisely:

| State | What is accepted |
| --- | --- |
| The anchor names an entry of this file but is behind it, between an entry's fsync and its anchor write landing | Any state at or ahead of the anchored entry. The guard LAGS: everything before the anchored entry is still refused. One entry after two failed attempts; a keyring outage widens it to the appends made during the outage, bounded by the next successful write |
| No anchor has ever been written for this path: a new log, or the first keyed use of a log only unkeyed writers wrote | Anything at the path whose chain verifies. The guard is OFF: adoption takes the file as it finds it, so a rollback performed before that first acquisition becomes the baseline. A repointed `audit_log_path` does not reach this state on its own: the audit binding refuses it until the operator acknowledges it. Nor does a deleted anchor while `PriorAnchoring` finds prior-anchoring evidence; see **Missing anchor**. There is no earlier anchored state to compare against, which is why this cannot be closed rather than why it is harmless. A log with keyed history first needs `stellar-agent audit bind-carriers --profile <NAME>` with every wallet process stopped. |
| A file a rotation created, until its first append's anchor write lands: the anchor still names the archive's handoff | Any prefix of that file, down to empty, provided it chains from the handoff. The guard is OFF for that file: the rotation-completed rule re-derives from whatever is at the path. Normally one append wide, since the first append moves the anchor onto this file; a keyring outage spanning that append holds it open for the outage |

Every keyed open also requires the retained chains, bridges, root tags, entry
tags and authenticated prune seed to verify. An untagged archive requires an
operator history check and `profile rotate-audit-key` before keyed use.

The two OFF states share a shape: the anchor names nothing in the file at the path, so there is no tip to compare a candidate against. Entries in an ARCHIVE stay guarded throughout. A rolled-back prefix of the pre-rotation file cannot chain from the archive's handoff, so it is refused, and each keyed open and acquisition verifies every retained file, as `audit verify` does.

A keyring write outage that covers a rotation, failing both the handoff anchor and the first anchor of the new file, leaves the stored anchor on the pre-handoff tip. The live writer still holds the owed value. After a process exit, the next open and `audit verify` report a mismatch on an honest log, and recovery is `audit reanchor`.

Closing all three would need the anchor written BEFORE the entry it covers: an upper-bound reservation stored in the keyring ahead of each append. That is one keyring round trip per audit row and makes a keyring outage block or unaudit appends, which is a worse failure than the window it removes. The entry stays durable first.

**Appended forgeries.** The anchor detects rollback, truncation, and substitution; the entry tags detect appended forgeries past the boundary row. The entry-to-entry chain hash is unkeyed, so anyone who can write the file can append a well-formed entry chaining off the current tip. Past the boundary such an entry carries no valid tag, so keyed writers refuse the tail (`unauthenticated_tail`), `audit verify --profile` fails with `audit.entry_tag_invalid`, and the readers never reach it, because they stop at the writer's verified tip. What remains open:

- Code that can read the profile's audit key can compute valid tags.
- Rows before the boundary row are covered by the anchor only; the boundary absorbs an unanchored tail once and records its count.
- `audit verify` without `--profile` checks no tag.
- Zero-config logs written without an audit key carry no tags.
- Stripping tags inside the anchored prefix fails keyed verify until the next keyed open appends `audit_entry_tags_rekeyed { cause: open_repair }`.

`audit verify --profile` checks the anchored prefix in the same order as the writer. The file must reach the anchored offset, the entry there must hash to the anchored tip and end exactly at that offset, and the entries up to it must be the anchored count. Both read the entry through the same functions, so for a log whose chain verifies they give the same reason for a changed anchored prefix. With tags in force it also requires a valid tag on every entry past the boundary, the anchored prefix included, and a checked keyed writer verifies those tags across the retained history after its open-time repairs and at every keyed acquisition.

**Cross-file seed.** Opening the active file needs the hash its first entry chains from: the zero block for the first file of a chain, the outgoing file's handoff entry once the log has rotated. `initial_chain_seed` reads only the newest archive's last line, by the same rules as every other row, and requires it to BE a rotation handoff naming that archive, refusing with `audit.rotation_bridge_unusable` otherwise, so a file dropped into the audit directory under a later timestamp cannot redirect the bridge. That seed check is structural. The checked keyed open and every keyed acquisition then verify the whole retained history, as `audit verify --profile` does. Each walk checks every chain, bridge, root tag, entry tag and authenticated prune seed. Every replay inside the writer seeds through this one function; none names the zero block directly. The seed also carries the handoff's `entry_tags` flag and tag, so tags stay in force across a rotation and a prune.

**Repair.** `stellar-agent audit reanchor --profile <name> --acknowledge-rollback` is the only way out of a mismatch or a missing anchor. It replays the whole log first, so a broken chain is refused rather than blessed. It writes the current tip as the anchor, increments a monotonic per-path re-anchor counter in the keyring, and appends an `audit_tip_anchored { reason: rollback_acknowledged, previous_anchor }` row. Without the flag it reports both anchors and exits 1 with `validation.acknowledgement_required`, changing nothing. When tags are in force and the active file ends in entries without a valid tag, the verb also requires `--acknowledge-unauthenticated-tail`; it keeps those entries and appends `audit_entries_quarantined { quarantined_count }` directly after them, in the same file and before its `audit_tip_anchored` rows. A tail that ends on a rotation handoff without a valid tag refuses with `audit.reanchor_failed` and names the line to remove. Readers skip quarantined rows. A changed audit binding needs `--acknowledge-binding-change` instead, and both flags when the current path's anchor also disagrees; see **Audit binding** below. See [Audit-log recovery](audit-log-recovery.md).

**Audit binding.** A persisted profile's audit log is bound in the keyring, at service `stellar-agent-auditbinding-<profile>` and account `default`, to the SHA-256 of its lexically normalized `audit_log_path` and to its audit-key coordinate. The record is JSON, `{"version":1,"log_path_sha256":"<64 hex>","audit_key":{"service":"...","account":"..."}}`, and parsing is strict. The coordinate derives from the selected profile name only. Before a keyed writer loads the chain-root key, it compares the profile with the record:

| Record | Persisted profile | Synthesized profile |
| --- | --- | --- |
| Absent | Record the profile's binding once the key has loaded, and continue; a failed write fails the acquisition with the keyring code | Continue; record nothing |
| Equal | Continue | Continue |
| Different or unparseable | Refuse with `audit.log_binding_changed` | Refuse with `audit.log_binding_changed` |

A read error other than an absent entry fails closed and writes nothing. The refusal names the profile and the remedy, never a path, a coordinate, or the record. `audit verify --profile` reads the binding without writing it and refuses a changed one the same way. `profile rotate-audit-key` checks it before it opens the writer, so a changed binding creates and anchors nothing at the repointed path, and records an absent one after the writer opens. The read-only smart-account verbs refuse rather than fall back to an unkeyed writer. Unkeyed writers, the startup advisory included, read and write no binding.

`audit reanchor --acknowledge-binding-change` accepts the change. The verb checks the binding before it opens the repair writer, because opening creates the directory, the lock sidecar, and the log file. It decides whether the current path's anchor disagrees with its log, by the rule `audit verify` applies or because the stored value cannot be parsed, and decides again under the writer's lock. A file ahead of its anchor agrees. An absent anchor disagrees when a chain-root sidecar or the row evidence of the missing-anchor rule shows prior anchoring; the decision under the lock reads the rows from the writer's replay of the active file, as the writer's own missing-anchor refusal does. With an agreeing anchor, or an absent one without that evidence, the binding flag alone is required and `--acknowledge-rollback` is ignored; with a disagreeing anchor both are required. The verb replays the current file and reads the anchor of the old path at the coordinate the recorded binding names. It anchors the current tip and bumps the current path's re-anchor counter once. It appends `rollback_acknowledged` when the anchor disagreed, then `binding_changed`, which names the old path's anchor as `previous_anchor`, both carrying the one bumped count. It stores the new binding last, so a run that stops earlier leaves the refusal in place. An unparseable record gives `previous_anchor` none.

The default `audit_log_path` derives from the OS data directory, which follows `$HOME` and `$XDG_DATA_HOME`. Two profile files of one name in two data roots that share one keyring bind different digests and refuse each other. Set an explicit `audit_log_path` in such a deployment.

### Closed wire-code set

Every `VerifyError` maps to one code from a fixed set; the line number and file basename go in the envelope `detail`, never the code, keeping cardinality bounded:

`audit.chain_broken`, `audit.rotation_gap`, `audit.hmac_mismatch`, `audit.hmac_sidecar_missing`, `audit.entry_tag_invalid`, `audit.too_many_rotated_files`, `audit.non_regular_file_log_path`, `audit.parse_error`, `audit.path_contract`, `audit.log_not_found`, `audit.io_error`, `audit.signer_set_canonical_body`, `audit.partial_rotation`, `audit.tip_anchor_mismatch`, `audit.tip_anchor_missing`.

The writer adds its own refusals outside that set, carried in the envelope detail rather than as `VerifyError` codes. `audit.writer_locked` means another process holds the writer lock. `audit.rotation_bridge_unusable` means the newest archive's handoff fails validation, the archive naming space is exhausted, or a rotation target already exists. `audit.outbox_busy` means the audit outbox lock stays held past its wait. `audit.outbox_unusable` means a queued outbox line does not parse, does not authenticate, sits out of place, or is not an operator row (`approval_attested`, `approval_attested_remote`, `approval_rejected`, `approval_rejected_remote`, `approval_revoked`, `profile_halted`, or `profile_resumed`). It also means that the outbox is not a regular file or is larger than a full queue. `audit.outbox_evidence_unusable` refuses consent evidence files that do not match the owner state. `audit.key_replaced` refuses a writer whose loaded audit key is not the stored key. `audit.tip_anchor_unavailable` means keyring-held audit state could not be read or written. The audit verbs report a classified keyring refusal on that state under the keyring's `auth.*` code. `audit.row_too_large` refuses a row over the byte cap. `audit.outbox_rows_missing` refuses a missing or changed committed queue prefix, and changed watched state of the outbox generation a carrier binding retired. `audit.outbox_loss_not_found` refuses an acknowledgement without a queued-row loss. `audit.outbox_full` and `audit.outbox_row_too_large` refuse a queued row at the outbox bounds described under [Writer lock and reader concurrency](#writer-lock-and-reader-concurrency). Each keeps its own code rather than `audit.chain_key_unavailable`. Two writer refusals reuse codes from the set above with their own reasons. `audit.tip_anchor_mismatch` with reason `unauthenticated_tail` refuses a tail past the anchor without valid entry tags. `audit.chain_key_unavailable` refuses an open without the audit key on a log that shows keying. The carrier refusals are `audit.carrier_replaced`, `audit.carriers_unbound`, `audit.carrier_identity_unavailable`, `audit.carriers_busy`, and `audit.carrier_binding_incomplete`. The audit verbs report them under their own envelope codes, while value verbs keep `audit.chain_key_unavailable` with the carrier code at the head of the message. They protect the writer, drain, and outbox roles with handle identities recorded in the keyring. `audit bind-carriers` enrolls them with every wallet process stopped and isolates stale holders with generation-specific queues and commitments.

The value-verb pre-flight surfaces those and the rest of the writer's failure classes the same way. It stays fail closed for all of them, and each refusal names the remedy for its own condition. A tip-anchor mismatch carries `audit.tip_anchor_mismatch` and a missing anchor carries `audit.tip_anchor_missing`; both name the repair verb. A changed audit binding carries `audit.log_binding_changed` and names `audit reanchor --acknowledge-binding-change`. A condition about the LOG (held lock, unusable bridge, broken chain, an anchor that cannot be read or written, busy or unusable outbox, missing or changed committed outbox rows, I/O) carries `audit.chain_key_unavailable`. The detail carries the specific `audit.*` sub-code, after the writer's own context where the writer adds one, with a pointer to the recovery runbook. Unusable consent evidence carries `audit.outbox_evidence_unusable`. Registry path or key conflicts and a writer without an anchor store fall to the open-failed wording. `audit verify`'s tip-anchor refusal carries the verifier's own message under `audit.tip_anchor_mismatch`, with the anchored and observed counts and offsets, rather than the signing-path wording; its missing-anchor failure carries `audit.tip_anchor_missing` with the evidence and the observed count and offset.

A missing primary log surfaces `audit.log_not_found` and is classified validation-class (user-actionable: nothing has been written yet, or the path is wrong), distinct from an integrity violation.

On Unix, the non-regular-file check opens with `O_NOFOLLOW | O_NONBLOCK` and checks `is_file()` on the opened descriptor. On Windows, it checks `symlink_metadata()`, opens with `FILE_FLAG_OPEN_REPARSE_POINT`, and rechecks `is_file()`. This closes the symlink-redirect surface. A detected mid-rotation crash state (`PartialRotation`) is surfaced as an error and requires operator intervention; it is never auto-recovered, because silent recovery could mask a tamper attempt that manufactured the same directory state.

### Value-action emission sites

The commit and submit paths in the following table write `value_action_pending` through the submission recorder before the send. It carries the SAME value legs the policy gate sized (single-derivation invariant: the legs are the `ValueEffects` the gate evaluated, never re-derived at the emission site). The locally computed transaction hash is recorded redacted (first-8-last-8); the row never carries key material. A row the writer cannot append refuses the send with `submission.record_unavailable`. A reported success writes no further audit row. Mainnet retains its Pending receipt until checked recovery; standard testnet records the report. A DeFi adapter that instead FAILS at submit records a `sa_raw_invocation` row (with the mapped `SaInvocationResult`) in its error arm.

Each `ValueLegRecord` records its destination redacted first-5-last-5, never in full. `ValueLegRecord::from_payment_leg` builds a payment leg and refuses a destination that is not a canonical G account, M address, or C contract. It adds `destination_sha256`, the lowercase hexadecimal SHA-256 of the complete destination's UTF-8 bytes. The hash tells two M addresses of one account apart without recording either. The generic `From<&ValueLeg>` conversion sets no hash, so x402, MPP, and contract legs keep their wire form. The field is omitted when absent. Rows written without it read as `None`, serialize to the same bytes, and keep their chain hashes; verification never derives a hash.

x402 authorization signing is the exception to the row kind and to the timing. It writes `x402_payment_authorized` (its own `EventKind` carrying legs, network, and scheme) rather than `value_action_pending`. The wallet signs the payment authorization without submitting it. The signed authorization still leaves the wallet: the payment flow re-simulates the signed entry against the configured RPC. That RPC therefore observes the signed x402 authorization and is part of the trust boundary.

The ordinary path, `exact::create_payment`, receives its clients from the host. Its `validate_requirements` refuses a mainnet passphrase or a mainnet-pattern endpoint before any request. `exact::create_payment_authorized` takes proofs for the checked chain and returns the payment with its release authorization. It builds its primary client from the checked context and uses the network library to obtain any required witness. Both paths share the checks below.

Before signing, the payment flow requires the first simulation to return one unsigned legacy `Address` entry for the payer. Its root invocation must equal the built SAC `transfer` and carry no nested calls; any other answer returns `UnexpectedAuthEntries` before a signing primitive or the transmit gate runs. After the re-simulation, it requires exactly one decodable result, whose authorization entries are empty or equal to the signed entries. A missing, additional or undecodable result returns `RpcSimulateFailed`, other entries return `UnexpectedAuthEntries`, and no payload is returned.

The library uses one primary client for both simulations. Before the first simulation, it calls `getNetwork` to check the endpoint. The ordinary path checks the profile passphrase and refuses mainnet. The authorized path checks the chain and protocol required by the checked context. If the probe fails, the library returns `EndpointIdentity` with the underlying error code. Both simulations must carry no restore preamble, a `minResourceFee` between 1 and 10,000,000 stroops, and transaction data that lists no archived entries and embeds a resource fee no larger than that minimum. The signed window is `ceil(min(maxTimeoutSeconds, 300) / 5)` ledgers after the first simulation's ledger, and an overflow refuses. A `getHealth` read on the same client must report `healthy` at a ledger before expiration. The first simulation lies at most one ledger ahead of it, and the re-simulation at most one ledger behind it and before expiration. These are consistency checks against one endpoint.

On the ordinary path, the tool prepares the cross-check witness before the signer load when the payment's amount reaches the asset's threshold. Its oracle client is the only other client of the payment; `create_payment` builds none. Between the first simulation and the health read, the oracle simulates the same unsigned envelope. Its answer must carry no error and no restore preamble and hold exactly one result. Its authorization entries match the primary's in count, `Address` credentials, address, and root invocation, with a `Void` signature. Its `minResourceFee` lies between 1 stroop and the ceiling. Its ledger trails the primary's by at most two and lies before the signature expiration. Nonce and expiration are not compared. A disagreement returns `CrossCheck` with `simulation.divergence` before a signing primitive runs. That comparison is the independent evidence that the transfer simulates and that the ledger the expiration derives from is current. The oracle's answer is never signed and never replaces the primary's: the nonce, the resource data, and the fee still come from the primary RPC. The health read keeps the identity deadline, so a witness that runs past it refuses at the health read, before signing.

The checked Soroban library retains an oracle ledger observation below threshold and returns `not_required`, without a full simulation witness. See the [protected bound-payment requirement](../protocols.md#x402-v2-exact-stellar-payer-side) for the operator consequence and API contract.

The transmit gate writes the row under the writer guard and requires a current anchor before and after it. The `x402_payment_authorized` rows record the governing Allow or RequireApproval decision, the payment value leg, network, scheme, any required witness, and `signature_expiration_ledger`.
That ledger bounds the signed authorization's validity. After the signed simulation starts, each protected x402 error reply appends a sentence that names that ledger. The signed authorization may have reached the configured RPC, and the host accepts it through that ledger whatever the wallet does next. A failure withholds the authorization with the mapped audit refusal. A failure after the row adds an `x402_authorization_withheld` row with the same `request_id` and a `failure_stage` label. The labels are `anchor_unavailable`, `resimulation`, `response_processing`, `encoding`, `payload_release`, `terminal_approval`, and `release_record`. On standard testnet, the anchor stage precedes transmission and keeps admitted spend. On mainnet, it precedes intent consumption, and the claimed intent keeps its spend counted. A missing, additional or undecodable re-simulation result is stage `resimulation`. The same stage covers restoration requests and results outside the fee or ledger bounds. Re-simulated entries other than the signed entries are stage `response_processing`. Intent consumption or exposure recording can fail after the gate and before the signed request. Both failures use `response_processing`. A failed send-by check or release consumption uses `payload_release`.
A failure to consume a pending approval after child consumption uses `terminal_approval`.
The withheld row is best-effort. The wallet logs a write failure at `error`.

On mainnet, a failed exposure write leaves the payment authorization in the wallet.
The authenticated tool has already posted its signed sign-in challenge.
The wallet tries to record `not_sent` and reports `response_processing` in the withheld row.
After exposure a failure normally leaves `sent_outcome_unknown`.
The wallet must confirm `payload_released` before returning a signature.
If that write fails, the wallet withholds the signature, reports `release_record` and keeps the debit, spent authorization and any used approval.
The record reads `sent_outcome_unknown` if the fallback write succeeds, `payload_released` if the release committed despite the error, or `sending` if neither write committed.
Once both endpoints report a ledger past the signature expiration ledger, recovery can move an exposed `sending` record through `sent_outcome_unknown` to `expired` in one commit.

The payment intent authorization binds the entry's nonce and signature expiration ledger beside the intent digest, in memory; the ledger record binds the intent digest. `check_preimage_against_authorization` checks the network before the address: a preimage for another network refuses with `chain_mismatch`, on mainnet a foreign or unknown network with `chain_not_mainnet`, a type 10 preimage bound to anything but the enrolled agent account with `preimage_address`, another nonce with `entry_nonce` and another expiration ledger, earlier or later, with `entry_expiration`. A type 9 preimage encodes no address; the approved invocation binds its payer. `sign_soroban_auth_entry_authorized` takes a Testnet authorization in both builds, or a Mainnet one with `mainnet-write`, by value and returns the signature with the matching `Authorization<C, SignedSorobanIntent>`, so one authorization signs one entry. A signed intent is a relinquished signing authority, the only value `consume_soroban_intent` accepts; `into_signed` makes the same transition without signing, so a signed intent alone is no proof that a signature exists.

The x402 library accepts a checked testnet context in both builds. A mainnet context requires `mainnet-write`. Both MCP payment tools use these functions on mainnet. Both x402 payment tools use the retained mainnet payment flow on protected testnet in either build. Intent consumption, submission derivation and payload release each check the continued header's profile (`profile_mismatch`) and chain (`chain_not_mainnet` on mainnet, `chain_mismatch` on testnet), then that the store is the one that minted the record (`store_mismatch`), before any audit read or store transition. Intent consumption refuses an intent for another network (`intent_network_mismatch`) or consumer (`consumer_mismatch`), and its receipt keeps the entry's nonce and signature expiration ledger. The derivation requires exactly one final authorization entry (`derivation_mismatch` for any other count) equal to the expected entries, whose root is the consumed intent and whose `Address` or `AddressV2` credentials name the enrolled agent account (`preimage_address`) with the consumed nonce (`entry_nonce`) and signature expiration ledger (`entry_expiration`); source-account and delegated credentials refuse with `auth_entries_mismatch`.

On mainnet, the authenticated tool consumes the Message authorization before the SEP-10 signature. The payment intent is consumed before the signed simulation. The submit authorization is consumed before payload release. See [Authorization records and recovery](#authorization-records-and-recovery) for message receipt facts, ownership, and continuation.

On a protected profile, the tool consumes any pending approval after it consumes the release authorization. A failed or absent pending-record consume withholds the payload. The `payment withheld at terminal approval` prefix marks a refusal after the signed re-simulation. The x402 tombstone's `tx_hash` contains the lowercase final-envelope digest. The digest hashes the final envelope's base64 text, rather than a chain transaction.

| Surface | Verb / tool | Row |
| --- | --- | --- |
| MCP | `stellar_pay_commit`, `stellar_create_account_commit`, `stellar_claim_commit`, `stellar_trustline_commit` | `value_action_pending` (sized legs) |
| MCP | `stellar_dex_trade`, `stellar_defindex_vault_deposit`, `stellar_defindex_vault_withdraw` | `value_action_pending` (sized legs) before the send; `sa_raw_invocation` on submit failure |
| MCP | `stellar_x402_create_payment`, `stellar_x402_authenticated_payment` | `x402_payment_authorized` (its own `EventKind` carrying legs, network, and scheme, plus a passed witness when the payment required one), fatal, before the signed re-simulation. `x402_authorization_withheld` follows a later failure, at a stage the paragraphs above list. Mainnet `x402_payment_authorized` rows record the governing Allow or RequireApproval decision before signed re-simulation. Later withholding rows identify the failed stage and carry the same request identifier and decision. |
| MCP | `stellar_sep43_sign_and_submit_transaction` | `value_action_pending` (the allowed payment legs; empty for a transaction without one) |
| MCP | `stellar_sep43_sign_transaction` | `opaque_payload_signed` (the allowed payment legs; omitted when empty) |
| MCP | `stellar_sep43_sign_auth_entry` | `opaque_payload_signed` (the allowed token legs; omitted when empty) with an `allow` decision |
| CLI | `pay`, `claim`, `accounts create` (sponsored mode only), `trustline` | `value_action_pending` (sized legs) |
| CLI | `trade`, `vault deposit`, `vault withdraw` | `value_action_pending` (sized legs) before the send; `sa_raw_invocation` on submit failure |
| CLI | `pool init` | `value_action_pending` (empty legs) |
| CLI | `smart-account execute`, `smart-account timelock schedule`, `smart-account timelock execute` | `value_action_pending` (empty legs for an unvalued contract call) |
| CLI | `smart-account multicall` | `value_action_pending` (the legs of the bundle's value-moving inner calls) |

A policy decision that carries no value effects yields a pending row with empty legs on every surface.

The value descriptor reaches the emission site through the policy engine's `evaluate_full` / `evaluate_with_value_full`, which surface the sized `ValueEffects` on the allow path; the decision-only `evaluate` / `evaluate_with_value` views discard it and must never gate a value-moving dispatch (see the rustdoc on those methods). Rows are written under the profile's `audit_log_hash_chain_key_id`, loaded through the single `stellar_agent_network::keyring::load_hmac_key_32` source, so `audit verify` covers them.

The submission recorder writes the pending row in its pre-send step (`WalletSubmissionRecorder::pre_send` and its bound and authorized forms in `stellar-agent-network`), the same site on every surface. The DEX and DeFindex adapters write only the `sa_raw_invocation` row of a failed submit (`emit_sa_raw_invocation_failure` in `stellar-agent-smart-account`). The smart-account verbs also write their own `sa_*` domain rows.

### Authorized accounting batches

`record_authorized_window_states` prepares each tool's evaluated effects in order.
It collects every accounting entry before calling durable admission once.
Admission holds the window-state lock while rereading authenticated state and checking all entries.
A refused batch adds no usage, including when a later item cannot be sized.
Preparation changes only memory; the next dispatch reads the durable state into its own image.
`record_authorized_window_state` admits one tool's effects through the same durable admission, lock, and checks.

The batch helper's durable admission runs generation work under the window-state lock.
The lock is released when durable admission returns.
The generation counter advances before replacing the file.
A failed replacement leaves a generation mismatch and stops later use.
No recovery verb repairs that mismatch; create a profile under a new name.

Amount admission checks stored rows, fallback shares, bundle overlays, and proposed legs without saturation.
Raw queries return typed overflow errors and keep the stored records.
Callers with a governing period or total limit return that limit's denial code, except that an overflowing stored total-budget sum remains an invalid-state error.
An unlisted amount overflow returns `AccountingOverflow`.
Period and unlisted overflow payloads omit unrepresentable usage figures.
Durable accounting checks both amount and count addition before publication.
Ordinary and total admission map count overflow to the entry's denial code.
Unlisted admission keeps `AccountingOverflow` for count overflow.
Core in-memory query counts and reset-report counters still clamp.
Accounting horizons use checked seconds-to-milliseconds conversion and addition.
An unrepresentable legacy horizon returns `AccountingOverflow` and keeps the authenticated exposure.
The wire mapping depends on the entry point:

| Surface | Code for durable accounting overflow |
|---|---|
| CLI policy-engine hydration and MCP policy-window read | `policy.accounting_overflow` |
| MCP x402 payment admission | `policy.accounting_overflow` |
| Submission recording and recorder hydration, CLI and MCP | `submission.record_unavailable` |
| Signed-intent recording | `submission.intent_record_unavailable` |
| MCP admission of SEP-43 effects, message signatures, SEP-24 sessions and Friendbot requests | `policy.engine_required` |
| MPP accounting, CLI and MCP | `mpp.state_unavailable` |
| State inspection | `policy.window_state_unverifiable` |

New transaction time conversions are checked even without holds or pending entries, before any write.
Diagnostic reads that do not evaluate that horizon remain available.
Authorized rows use the window formats described below. The highest supported version is 23.

`opaque_signing_opted_in` reads the first matching rule's flag.
It defaults to false and returns true for the Noop engine.
The query supplies consent information; the rule's decision still governs the call.
The signing audit constructor accepts ordered evaluated legs.
An empty vector is omitted and historical rows deserialize with empty legs.
Transaction and auth-entry signing pass their allowed payment legs; message-signing callers pass empty vectors.

### SEP-43 transaction effects

Invariant: a wallet signature on a caller-supplied transaction authorizes no
valued debit that its payment-route rule refuses or escalates for the same
signed asset, amount, recipient and memo. The tool's own rule must also allow.
Admitted usage is durable before the signer loads and is never refunded.

`sep43_sign_supplied` in `crates/stellar-agent-mcp/src/tools/sep43_effects.rs`
is the one sequence of the two transaction tools and the auth-entry tool. An
explicit mode selects sign, submit or auth entry. It runs:

1. `unsupported_write_refusal`: every protected profile, read from
   `security_profile()`. Mainnet
   refuses with `network.mainnet_write_forbidden`, protected testnet with
   `profile.protected_writes_unavailable`.
2. Address forms and, for a transaction, the free place for a signature, then
   `dispatch_gate` with the tool's own rule.
3. `sep43_check_caller`: any `address` when the signer account is not a
   G-strkey, then a wrong `address`, then a wrong `network_passphrase`. The
   answer names the signer account only when it is a G-strkey.
4. `sep43_effects_gate` or `sep43_auth_entry_gate`.
5. For a submission, the primary client. One client serves the source read,
   the leg decisions and the send. A missing credential refuses at the first
   source or leg read of step 4, or here when no read ran.
6. Audit writer, `record_admissions`, `load_sep43_module`, signature.
7. Sign-only spends the approval and writes its row; submit hands the signed
   envelope to `sep43_submit_signed`.

`sep43_effects_gate` runs these steps:

1. List the operation sources other than the wallet with
   `transaction_source_candidates`, read their signer sets, then decode with
   `transaction_effects_for_sources` under the profile's wallet key. A key
   that does not parse counts every source and fee payer as the wallet.
2. Refuse decoder errors: malformed, legacy, negative-field and unreadable
   memo errors, a malformed asset code of a valued operation and a trustline
   on XLM with `sep43.invalid_xdr`; merges and authority changes with
   `policy.deny.unsizable_value_effect`.
3. Refuse any unvalued effect unless `opaque_signing_opted_in` holds for the
   tool's own descriptor.
4. Check a wallet-paid fee: the inclusion fee, rounded up per operation, under
   the classic cap at full width; and for a resource transaction, the full
   total under `check_contract_transfer_fee_cap`.
5. Stage the own rule's count for the sign-only tool. Return here when no
   payment leg exists. The signer-set read of step 1 has run, and no balance
   read follows.
6. Read the wallet account once and each recipient base account once.
7. Evaluate each payment leg in operation order with
   `evaluate_policy_in_snapshot` under the outer dispatch's frame. The
   evaluation copy carries a zero fee, and the account view subtracts the
   wallet fee and earlier native debits, classic or through the native asset
   contract.
8. Retain the returned effects of each Allow and each approval requirement
   for admission and audit.
9. Collect the approval requirements: the own rule's `RequireApproval`
   outcome and the leg's `RequireApproval` decision. Without one, return.
   `approvable` admits a `Tx` envelope with one operation, valued from its
   signed arguments on the pay, create-account or trustline route, that
   `classic_summary` shows. Any other shape refuses with
   `policy.approval_required_unsupported`. For the own rule this refusal
   follows step 2 and precedes step 3.
10. The requirement with the smaller `ttl_seconds` governs; a tie takes the
    operation's. Without a proof, persist one pending approval over the
    envelope text, with summary values from `classic_summary`, and return the
    approval response through the business channel. Nothing is admitted or
    signed.
11. With a proof, run `verify_attestation_gate` with the governing request,
    kind `Payment` or `Trustline` and the caller's envelope text. Half a
    proof refuses there. On success, `Sep43Effects` carries the nonce and
    `PolicyDecision::RequireApproval`.

`record_admissions` then admits every staged item in one batch through
`record_authorized_window_states`. A limit denial keeps its code; any other
store failure refuses with `policy.engine_required`.

An approval releases one signature. The submitting tool's recorder binds the
nonce to the send receipt and tombstones the approval on every sent outcome.
On protected profiles, a receipt of a canonical
operation's attempt keeps the nonce for a successor attempt instead. Its
tombstone stays owed while the operation is neither terminal nor past its
execution expiry. The next repair after that writes the tombstone and
acknowledges eligible receipts of the nonce. Durable `NotSent` receipts remain
unacknowledged when no independent exposure evidence overrides that outcome.
The receipt
claim, under the writer, window and receipt locks, and the CLI and MCP
receipt checks admit a nonce that another receipt holds only when that
receipt's attempt has a checked non-inclusion of the same canonical
operation.
Approval repair uses the window on testnet and mainnet.
A bound signed intent establishes exposure. Otherwise it examines every
matching classic operation attempt.
Any outcome other than `NotSent` establishes exposure; an outcome still
absent makes the evidence ambiguous.
Matching attempts all ending `NotSent`, without a bound intent, prevent
consumption and acknowledgement even when the receipt is marked submitted.
The same exclusion applies to sibling receipts of that nonce.
A reservation alone proves no exposure.
A submitted receipt with ambiguous or missing evidence remains eligible.
An unsubmitted receipt needs durable exposure or the live recorder's exposure
knowledge before repair consumes its approval.
With durable exposure, repair also attempts the missing submitted mark.

If the recorder is gone and no durable identity or attempt identifies the
exposure, an unmarked receipt remains diagnostically ambiguous.
The receipt's approval binding still refuses a second commit of that nonce.
No storage format or version changes for this repair.

The sign-only tool opens the approval store after signing and, under the
store's writer lock, checks the entry is live and consumes it with the local
transaction hash and `ConsumedOutcome::Unknown`. A failed check or write
returns `submission.record_unavailable` and withholds the signature. Its
`opaque_payload_signed` row records `require_approval`.

| Operation | Outcome |
| --- | --- |
| Payment, path payment (either kind) | `stellar_pay_commit` rule, a wallet payment to itself included; an incoming payment from another source has no effect |
| Create claimable balance | One `stellar_pay_commit` leg per claimant other than the source and, for another source, the wallet; a wallet-sourced balance with no other claimant takes one leg to the wallet |
| Create account | `stellar_create_account_commit` rule |
| Change trust (credit asset; XLM refuses as malformed) | `stellar_trustline_commit` rule; a wallet-sourced pool share line is its own trustline operation without an asset, another source's has no effect |
| Claim claimable balance | `stellar_claim_commit` rule |
| Source-account token `transfer`, `transfer_from`, `approve`, `burn`, `burn_from` | `stellar_pay_commit` rule with the contract address as asset; a zero approval has no effect |
| Contract call with an unvalued node (mixed tree) | Needs the opt-in; each retained token leg still takes the pay rule |
| Nonzero offer, liquidity pool deposit, wallet reserve sponsorship, clawback from the wallet | Needs the opt-in |
| Wallet account merge; signer, master weight or threshold change | Refused; another source's merge into the wallet has no effect |
| Manage data, bump sequence, inflation, allow trust, trustline flags, claimable balance clawback, end sponsoring, revoke sponsorship, pool withdraw, footprint extension and restoration | No effect |
| Fee bump | Outer fee only; inner operations carry no effect |

A native asset contract transfer keeps its contract address. Reserve criteria
count it as a native debit, and known-issuer checks fail closed. A fee paid by
another account has no cap and no reserve debit in this gate. Address
credentials carry their own signatures and add no effect.

The table lists value effects. `TransactionEffects::reserve_entries` separately
counts the base reserves that the operations of every source add to the wallet,
those of excluded sources included, and `minimum_reserve` adds them to every leg.

Source attribution: `transaction_source_candidates` runs the structural and
negative-amount checks over the whole envelope, then lists the distinct base
keys of operation sources other than the wallet, skipping operations without
an effect for any source. The gate reads their signer sets with
`fetch_account_signers` in one request on the probed primary endpoint, before
classification, audit and admission, and holds no lock across the read. A
source counts when its master key or a plain ed25519 signer, at any weight,
is the wallet key; no threshold is solved. `transaction_effects_for_sources`
skips every other source's operations before `decode_operation`, so they add
no leg, opt-in, refusal or memo refusal. Every read error refuses with its
own code. A fee bump, a call without a wallet key and a parsed wallet-only
transaction read nothing. Fee ownership and the tests for inflows, claimants
and sponsorship compare against the wallet key, as the operation table states. The set is the one observed for this
call and nothing caches it: a later signer change can make a retained
signature relevant to a source this call excluded. Approval eligibility and
binding use the original envelope, so two raw operations never qualify.

### SEP-43 auth-entry effects

Invariant: an auth-entry signature leaves the wallet only after the tool's own
rule and the `stellar_pay_commit` rule of every token leg the signing account
authorizes permit the same contract asset, quantity and recipient. The
authorizing account is the profile signer's G-key. One durable admission of
those legs and the own count precedes seed access and is never refunded.

`sep43_auth_entry_gate` takes the place of `sep43_effects_gate` in the sequence
of [SEP-43 transaction effects](#sep-43-transaction-effects):

1. Refuse an approval requirement of the own rule with
   `policy.approval_required_unsupported`, since no surface shows a preimage.
   Parse the profile signer account. A value that is not a G-strkey refuses
   with `policy.engine_required`: the debited account is unknown, and an
   empty valuation would sign unbounded transfers.
2. Run `stellar_agent_sep43::signing::validate_soroban_auth_entry` for that
   key: the signing checks for base64, bounded XDR, envelope type, network,
   mainnet and the type 10 binding, without a signer. Signing repeats them
   and compares the signer's actual key.
3. Walk the invocation with `authorized_invocation_effects` for
   `ScAddress::Account` of that key. An unvalued node requires
   `opaque_signing_opted_in` on the tool's own descriptor; its token children
   stay legs.
4. Stage the own rule's count. Evaluate each leg on the pay route through the
   shared leg evaluation of the transaction gate: the outer frame, a zero
   fee, no memo, one wallet read and one read per recipient base account.
   Without a leg nothing is read.
5. Refuse a leg's `RequireApproval` with `policy.approval_required_unsupported`.
   No pending approval is stored, so the transaction approval wrapper is never
   reached.

The sequence then runs the audit pre-flight, `record_admissions` and the signer. The
row passes the admitted legs. The lock order is the audit writer sidecar, the
window-state lock inside admission, released before signer acquisition. No
approval lock is taken. A repeated preimage is a new signature and charges
again; there is no idempotency key or stored signature.

### Key-write emission sites

Each `profile` command that writes long-lived key material to the keyring, and `counterparty rotate-hmac-key`, records a `keyring_key_written` row after the write succeeds, naming the key slot (`key_purpose`) and the keyring coordinates. The signer and owner-key enroll commands additionally record a redacted (first-5-last-5) public address; the RPC credential enrollment and the HMAC-key rotations record none. The row NEVER carries a key value, seed, base64 material, or any derived secret.

| Command | `key_purpose` | Public address |
| --- | --- | --- |
| `profile init`, per key it creates | `audit_hash_chain_hmac`, `nonce_hmac`, `attestation_hmac` | none |
| `profile init`, with a signer | `mcp_signer_seed` | redacted derived address |
| `profile enroll-signer` | `mcp_signer_seed` | redacted derived address |
| `profile enroll-owner-key` | `owner_public_key` | redacted owner address |
| `profile enroll-rpc-credential` | `rpc_credential` | none |
| `profile rotate-nonce-key` | `nonce_hmac` | none |
| `profile rotate-attestation-key` | `attestation_hmac` | none |
| `profile rotate-counterparty-key` | `counterparty_cache_hmac` | none |
| `counterparty rotate-hmac-key` | `counterparty_cache_hmac` | none |
| `profile rotate-audit-key` | `audit_hash_chain_hmac` | none |
| `profile rotate-policy-state-key` | `policy_window_state_hmac` | none |

`rotate-audit-key` takes the audit writer's exclusive sidecar lock first and holds it throughout. No other process can append or rotate while the per-file sidecars are being rewritten. The MCP server acquires its audit writer when an operation needs it, such as a commit preflight before signing. MCP balance reads do not acquire it. Under V1, payment simulations can reconcile overdue reservations, acquire the writer, and deliver owed accounting events. The registry normally caches the writer and holds its lock until process exit. A replaced-file refusal during acquisition marks the cached writer for eviction. After callers release it, the next acquisition drops it and checks the file at the path against the anchor. While the server holds the writer, rotation refuses with `audit.writer_locked`, even if the operation that acquired it later fails. The envelope carries that code in its detail, as the `approval.*` and `counterparty.*` lock codes do. Acquiring the writer also runs the tip-anchor check before the key is touched, so a rolled-back log is refused with the profile's key left alone. With an old key it then checks the log's entry tags under that key, under the held lock, and refuses with that check's code (`audit.entry_tag_invalid` among them) before any key write. It then runs five steps in order. (1) It persists the new key. (2) It loads the key and switches the held writer to it. Once tags are in force, the switch appends `audit_entry_tags_rekeyed { cause: rotation }` tagged under the new key. (3) It appends the `keyring_key_written` row. (4) It reconciles the tip anchor and drains the audit outbox. (5) It re-signs every per-file chain-root sidecar with the new key. No file is rewritten. A crash between (1) and (2) leaves entries tagged under the old key past the newest keyed start. The next keyed open appends `audit_entry_tags_rekeyed { cause: open_repair }` and refuses with `audit.history_unverified` until a rerun of `rotate-audit-key` re-signs every root. A first mint appends no rekey row. Re-signing last is what covers a row that happened to open a new file: its chain root is brought onto the new key by the same pass. A drained consent row that opens a new file is covered by the same pass. The re-sign pass reads the replacement key from the keyring after persistence.

## Emergency stop

`stellar-agent profile halt` writes `<data_root>/profiles/<name>.halt`, and both
binaries refuse an agent action while it exists. The module is
`stellar_agent_core::profile::halt`.

### Marker read

`read_halt` returns `Ok(None)` only for a missing file. Every other outcome is
an error, and every caller refuses on an error: a directory or another
non-file at the path, a permission failure, a file over 4096 bytes, content
that is not UTF-8, TOML that does not parse or carries an unknown key, a
`halted_at` that is not an RFC 3339 UTC timestamp in whole seconds, and a
reason that breaks the reason rule. The stop therefore fails closed:
`profile.halted` for a valid marker, `profile.halt_unreadable` for any other
marker, and `profile.halt_unreadable` when the data root cannot be determined.
The read is bounded, and the handle closes before the content is parsed.

### Marker write and removal

`write_halt` writes a temporary file in the `profiles` directory, syncs it, and
renames it over the marker. `clear_halt` removes the file and treats a missing
file as success. Neither keeps a handle open past the call, so on Windows a
concurrent reader never blocks a rename or a removal, and a reader sees the old
marker or the new one.

### Check points

- **MCP server.** `call_tool` checks the marker before it dispatches to any
  tool handler. The check applies unless the tool's descriptor is read-only on
  both axes: `read_only_hint` is true and `value_kind` is `ReadOnly`. A tool
  without a descriptor is checked. `stellar_toolset_invoke` is registered as
  destructive, and the descriptor of the tool its `action` names decides its
  check. The server looks that name up exactly as sent, before dispatch. The
  handler repeats the check on the same unsanitized name before its gates. A
  dispatcher call without a string `action` is checked as the dispatcher. A
  classic or x402 handler repeats the shared entry check. Payment toolsets
  repeat it before routing. The check runs before the policy gate, the window-store reload,
  the reconcile pass, the keyring, and the network reads that some commit
  tools make before their gate. The marker is read on every such call and
  the profile is not reloaded, so a halt written while the server runs refuses the
  next call. Freshness checks repeat build and halt admission before owner,
  policy, and enablement reads. A call past its last check can finish.
  The eight classic entries, two x402 entries, and two toolset payment actions
  refuse unsupported mainnet builds before halt. Other routed actions retain halt precedence.
- **CLI.** The four classic writes check structural/build refusals, then endpoint
  flags, then disk halt and the loaded protections after reconciliation. The checks
  precede the keyring, policy engine, signer, and first request.
  Contract account deployment, smart-account deployment, the submission of a
  verifier migration, pool initialization, and MPP authorization check halt and
  protection on disk, then route support for the loaded profile. A migration dry run
  skips this admission. Every other CLI write that checks the halt marker runs
  the same admission. The check is not inside signer constructors:
  they are shared with the MCP server, which would then read the marker twice
  per call, and several verbs make RPC requests before they build a signer.
  `crates/stellar-agent-cli/tests/cli/profile_halt.rs` runs one invocation per check site on a halted
  profile with no signer secret and a connection counter as its endpoints, so
  each site is shown to refuse before any signer read or request.
  `crates/stellar-agent-cli/tests/cli/halt_check_discipline.rs` holds the rule for new code: every
  production file that calls a signer constructor also calls the check, and
  every write verb of `smart-account rules` and `smart-account signers` calls
  it. Standard testnet `pay --build-only`, `claim --build-only` and
  `smart-account migrate-verifier --dry-run` build no signer and skip the
  check. `accounts create` checks before it splits into its sponsored and its
  Friendbot mode. The `accounts deploy-c` and `deploy-*` dry runs
  resolve the deployer key and are checked.

The approval surfaces (`approve`, the loopback inbox, the remote approver), the
key ceremonies (`profile sign-policy`, `enroll-*`, `rotate-*`), and read-only
commands do not check the marker, so the operator can repair a halted profile.
Nor do the CLI verbs that only record or reconcile local state
(`mpp receipt record`, `mpp settlement reconcile`, `mpp state prune`,
`tx status`): they sign and submit nothing, while their MCP counterparts are
not read-only and refuse.

After the halt check, `ensure_write_admitted` reads the stored protections.
A session loaded as standard testnet cannot write after the stored profile
gains mainnet protections on either chain. Admission returns
`profile.protections_enablement_invalid` and asks the operator to restart the command
or server. An unreadable file fails closed. A missing file lets a standard
session continue and leaves a protected session subject to its loaded checks.
Supported writes still need their own evidence.

`refuse_unsupported_write` returns
`network.mainnet_write_forbidden` on mainnet and
`profile.protected_writes_unavailable` on protected testnet.
The staged modes of `pay` and `claim` call it at their entry, before the endpoint flags and the halt check.
For smart-account writes, `accounts deploy-c` and `pool init`, the CLI calls
`ensure_cli_write_supported`. It runs `ensure_write_admitted` first, then
checks route support before network flags or signer access.
Pool initialization checks before the lifecycle lock and
again on the profile reloaded under it. MCP checks the server's security profile
before dispatch or approval lookup for SEP-43 transaction and authorization-entry
signing, SEP-43 and SEP-53 message signing, and rule creation. On testnet it also
checks before Friendbot funding and before the toolset action `stellar_claim`;
on mainnet both keep the answers of their later checks.
The MPP library function `commit_with_audit`, the smart-account library function
`submit_multicall_bundle` and the ordinary SEP-43 library signing methods check
the profile that their caller passes.

### Audit rows

`profile halt` writes the marker, then a `profile_halted` row carrying the
profile, `halted_at`, and the reason. `HaltMarker::new` redacts the reason
after it checks the length, so the marker, every refusal that shows it, and the
row hold the same text. The row is best effort: a halt
must never wait on, or fail because of, the audit log, and the result reports
`audit_row: not_written` when the append fails. `profile resume` on a halted
profile reads the marker, appends the `profile_resumed` row strictly, and only
then removes the marker. A marker that cannot be read refuses with
`profile.halt_unreadable` and writes no row. A row that cannot be appended
refuses and leaves the marker in place. A marker that cannot be removed after
the row refuses with `io.halt_marker` and leaves the profile halted. The
marker is therefore never absent before the row is written or queued: no agent
call passes the halt check during the append. A row queued in the audit outbox
is reported as `queued`, and a dropped tail of queued rows that carry no
reference, such as halt and resume, is not detected before delivery
([audit-log recovery](audit-log-recovery.md)). A `profile_resumed` row records that the command ran, and the
marker file decides the state, so a removal failure, or an append that reports
an error after its row landed, leaves a row on a profile that stays halted.
Resuming a profile that is not halted writes its row best effort. Both commands write through the operator-row sink of
`stellar-agent approve`: the keyed writer of their own process, or the audit
outbox when a draining MCP server holds the log. A
refused action writes no row of its own.

### Trust boundary

The marker carries no MAC. A process that can write the data directory can
create or delete it, as it can replace the profile files beside it. The halt is
an operator control against an agent that misbehaves through the wallet's
tools; it is not a defense against a compromised host account.

## Wallet unlock lifecycle

The unlock window bounds when the CLI environment signing path can access or transfer a 32-byte seed. The MCP server uses keyring signer handles. `Wallet` manages access; `LockedSeed` owns the stable home.

### Zeroizing seed and eager pin

`Wallet::unlock(profile_name, &seed, ttl_seconds, mlock_required)` is synchronous. It allocates a zeroed 64 KiB-aligned home, attempts its configured lock, then copies the borrowed seed and builds its signing key in that home. The lock covers the seed and the entire optional key slot. `region::lock` eagerly pins with `mlock(2)` on POSIX or `VirtualLock` on Windows. Each home occupies a separate allocation so another seed's drop cannot unlock its page. A page size above 64 KiB is a lock failure under `True` and `Warn`.

`signer_from_wallet` consumes the wallet and transfers its `LockedSeed` into the signing key. Signing and public-key reads borrow the key at that same address without constructing a second key. Drop clears the key slot, zeroizing its secret, then zeroizes the seed before unlocking and freeing the home, including on panic unwind.

When the lock succeeds, the seed and the signing key built from it stay in one locked, zeroize-on-drop page while their wallet or signer holds them. That page is not written to swap, but a hibernation image of the whole memory still holds it. The owner ceremony clears its parsing buffer before the signing operation runs. Copies that the strkey parser, signing library, and compiler make while a key is built or read or a signature is computed are not locked and are zeroized where those libraries allow. A keyring signer's per-signature buffer is not locked. The wallet does not claim that no copy of a seed reaches swap.

### MlockRequired postures

`MlockRequired` has three postures controlling behavior when `mlock` fails:

| Value | Behavior on `mlock` failure |
|-------|------------------------------|
| `true` (default Linux/macOS) | Fail closed: `WalletLifecycleError::MlockUnavailable`; unlock refused before the seed enters the home. |
| `"warn"` (default Windows) | Proceed with unprotected memory; emit `tracing::warn!`. |
| `false` | No lock attempted; no warning (operator accepts swap-disclosure risk). |

The posture is set in the profile file and is not overlayable.

A tolerated lock failure emits a structured warning with `profile`, `reason`, and `errno`, and returns those details to the caller. Callers with an audit writer record `wallet_mlock_failed` through `record_mlock_degradation`.

### TTL cap and RAII dispose

The default TTL is `DEFAULT_TTL_SECONDS` (30); the hard cap is `MAX_TTL_SECONDS` (600). `unlock` rejects `ttl_seconds == 0` or `ttl_seconds > 600` with `WalletLifecycleError::TtlInvalid`. The profile field `wallet.unlock_ttl_seconds` is validated against that range when the window is constructed: a value of 0 or above 600 is refused, never clamped.

`Wallet::seed`, `Wallet::signing_key`, and `Wallet::into_locked_seed` check the clock and refuse access after expiry. Expiry prevents new borrows; it does not revoke an existing reference. The seed and its signing key stay in their shared zeroize-on-drop page until their wallet or receiving signer drops them; the lock and its limits are described above. Standard-testnet environment signers keep them for their command, which can outlast the TTL. Runtime signing on protected profiles (mainnet and protected testnet) refuses environment seeds with `validation.protected_secret_env_refused` before identity preflight, the write context, any keyring read, environment read, or request, because the inherited environment block keeps an exported seed for the life of the process. On Linux the CLI sets `PR_SET_DUMPABLE 0` before its async runtime starts and refuses to run with `wallet.process_hardening_failed` when it cannot. `Wallet` and `SoftwareSigningKey` are `Send + Sync`; shared mutation requires caller synchronization.

## Headless keyring store

Windows Credential Manager requires an interactive logon session; a Windows service, an SSH/WinRM session, or a scheduled task fails every keyring read/write with `auth.keyring_interactive_session_required`. The `stellar-agent-headless-keyring` crate provides an opt-in, file-backed alternative for exactly this deployment shape. It implements `keyring_core::api::CredentialStoreApi` / `CredentialApi` and slots in behind the SAME `KeyringEntryRef` (service, account) coordinates every existing enroll/rotate/sign call site already uses. `keyring_core::Entry::new(service, account)` is unchanged everywhere; only which concrete store answers it differs.

### Activation surface

In production builds, `stellar_agent_network::keyring::init_platform_keyring_store` dispatches using `STELLAR_AGENT_KEYRING_BACKEND`.
An unset variable selects the platform keyring; `headless-env` and `headless-dpapi` select headless storage.
Any other value, also one that is not valid Unicode, refuses with `auth.keyring_config_invalid`.
A failed headless initialization returns an error without platform fallback.
Under `cfg(test)` or `test-helpers`, initialization keeps an existing store.
Without one, it initializes only recognized headless backends and refuses other selections.
CLI keyring initialization is command-specific; `counterparty list`, `refresh`, and `warm-up` open the store through `ensure_keyring_store`.
For MCP's initialization and subsequent policy-load checks, see [headless setup](../getting-started.md#set-up-a-profile).
There is no profile-file `[keyring] backend = ...` surface. Only `STELLAR_AGENT_KEYRING_BACKEND` selects the backend, because most call sites have no loaded profile in scope.

### Protection modes and trust model

| Mode | Env var | Primitive | Trust boundary |
|------|---------|-----------|-----------------|
| `headless-env` | `STELLAR_AGENT_HEADLESS_KEYRING_KEY` (32-byte URL-safe base64, no padding) | XChaCha20-Poly1305 (`chacha20poly1305` crate) | The env var is the root of trust: any reader of it can decrypt every entry. Targets Linux services and CI where a secret manager already injects env vars under trusted access control. |
| `headless-dpapi` (Windows only) | none | `CryptProtectData` / `CryptUnprotectData`, CurrentUser scope, with the entry's coordinate as optional entropy, via `stellar-agent-windows-identity`'s `dpapi_protect_with_entropy` / `dpapi_unprotect_with_entropy` (`CRYPTPROTECT_UI_FORBIDDEN`, never blocks on a UI prompt) | Processes running as the same Windows user can decrypt when that session can access the user's DPAPI master key. |

DPAPI depends on access to the current user's master key. Key-authenticated SSH
sessions can lack that access; an interactive desktop logon may help.
`headless-env` has no DPAPI dependency and requires its configured encryption key.
Under `headless-env` the profile's audit key, and with it the entry-tag key, stays
sealed from code that lacks the configured encryption key. Under `headless-dpapi`
any process of the same Windows user can read the audit key and compute valid
entry tags.
Protect failures report `auth.keyring_platform_error` with the operation, backend,
and fixed `CryptProtectData` diagnostic, including the numeric Windows code when
available. Unprotect failures keep a detail-free cryptographic error and map to
`BadDataFormat`; their wallet diagnostic reveals no decryption reason or code.

Both modes are tamper-evident and fail closed: XChaCha20-Poly1305 carries its own Poly1305 authentication tag (a tampered ciphertext fails to decrypt); DPAPI blobs are self-authenticating (`CryptUnprotectData` fails on a modified blob). Both modes bind `service`||`\0`||`account` to the value: `env-key` as AEAD associated data, `headless-dpapi` as DPAPI optional entropy. A ciphertext relocated to a different entry coordinate fails to open. A DPAPI entry sealed with no entropy opens through the call without entropy once; the read rewrites it bound to its coordinate under the store lock, only while the file still holds the value it opened, and a failed rewrite fails the read. Until that first read such an entry opens at any coordinate. An entry that opens neither way fails as a corrupt value. Owner public keys are stored as G-strkeys, a form no 32-byte symmetric-key loader accepts, and every symmetric-key loader refuses a key equal to the profile's owner public key.

### Mainnet

The headless store cannot detect restoration of an older store file.
Restoring it with an equally old audit log also restores the saved log tip, defeating the [tip anchor's rollback check](#keyring-held-tip-anchor).
For protected profiles on mainnet or testnet, `require_platform_keyring` refuses every non-platform active backend with `network.protected_keyring_backend_unsupported`.
`audit_readiness` applies this check before reading keyring entries; `profile enable-mainnet` delegates to the same rule.
`stellar_agent_network::keyring::active_keyring_backend` checks a registered headless store first, then the requested `STELLAR_AGENT_KEYRING_BACKEND` value.
Without either, it reports platform storage; an unknown requested value reports an unrecognized backend.
Standard protections pass this backend check, but `audit_readiness` refuses to issue a readiness proof for them.

### Storage

One JSON file for the whole host/user (not one per profile: the `(service, account)` coordinate space inside the file is checked against sibling profiles, mirroring the platform keyring's own single-shared-store shape) at `<canonical_data_root>/headless-keyring/store.keyring`. On Unix the directory has mode `0700`, and the store and its lock file have `0600`. Each write narrows a wider directory or lock file, refuses a lock file that is a link, and fails when it cannot narrow. A directory that belongs to another account, or whose owner lacks the read permission, fails with a text that says that access is denied and asks to correct the owner and the mode. A directory that is a link keeps its mode, because the user chose its target and may share it with other programs; the files in it are still for the owner only. An account that can write in the linked directory can delete the store or block its writes, but it cannot read a secret from it. Written atomically: temp-file + `sync_data` + rename + parent-directory fsync, the same discipline `PersistedWindowStore` (policy window-state) and the audit-log sidecar writer use. A corrupted or unparseable file fails every subsequent read closed (`keyring_core::Error::BadStoreFormat`) rather than silently behaving as an empty store. Every write takes a cross-process sidecar lock, `<store>.lock`, then re-reads the file, applies its one change, and rewrites it atomically, so concurrent writers in different processes are serialized. A write that waits about two seconds for the lock fails. Callers that map the error with `map_keyring_operation_error` or `classify_keyring_operation_error` of `stellar_agent_network::keyring` report `auth.keyring_platform_error` with a text that names the other process and the retry. These are the enrollment of the signer and the owner key, the key rotations, the RPC credential, the pool seed, `profile delete`, and the read of the nonce key. The policy window and the counterparty cache put the same text in their own errors. `stellar-agent-core` does not depend on this crate, so its accesses to the policy pin, the owner key, and the attestation key say only that the credential store operation failed. The MPP state and the nonce of a mainnet enablement also report a general failure. The text about the denied directory reaches the same callers. Reads take no lock, except the one read that rewrites a DPAPI entry bound to its coordinate.

### Audit and logging

Enrollments/rotations through this store emit the SAME `KeyringKeyWritten` audit row every existing profile command already emits. That emission is keyed off `keyring_core::Entry::set_password` succeeding, which is backend-agnostic. The store additionally emits a `headless_keyring.write` tracing log line naming the active protection mode (`backend = "headless-env" | "headless-dpapi"`), so the backend kind is visible in logs without a hash-chained audit-schema change. A DPAPI entry rewritten bound to its coordinate emits `headless_keyring.entry_rebound`.

## Nonce scheme

The nonce primitive lives in the `stellar-agent-nonce` crate (`crates/stellar-agent-nonce/src/lib.rs`). The MCP server mints a nonce at simulation time and verifies it at commit time through a replay window.

### Wire format and salt

A `Nonce` is 48 bytes, transmitted as URL-safe base64 with no padding:

```text
bytes[0..16]  = random salt (OsRng)
bytes[16..48] = HMAC-SHA256 tag (32 bytes)
```

The tag covers the salt. The salt gives uniqueness (two calls with the same envelope in the same millisecond still produce different nonces) and, as part of the full 48-byte nonce (salt plus tag), keys the replay window's HashMap. Because the tag authenticates the salt, every byte of that key is authenticated: a nonce with a changed salt byte fails verification with `HmacMismatch`, which the MCP reports as `nonce.expired`, before it is recorded in the replay window.

### HMAC input domain

```text
HMAC-SHA256( profile_nonce_key,
    NONCE_TAG_DOMAIN        ||   // 27 bytes, "stellar-agent-nonce-tag:v2\0"
    salt                    ||   // 16 bytes, bytes[0..16] of the nonce
    boot_nonce              ||   // 16 bytes, process-scoped
    SHA-256(envelope_xdr)   ||   // 32 bytes
    expiry_unix_ms          ||   // 8 bytes big-endian u64
    u32_be(len(tool_name))  ||   // 4-byte length prefix
    tool_name               ||   // variable-length UTF-8
    u32_be(len(chain_id))   ||   // 4-byte length prefix
    chain_id )                   // variable-length UTF-8
```

The domain constant versions the preimage layout, so a tag computed over any other layout does not verify. The length prefixes on `tool_name` and `chain_id` prevent boundary collisions between different `(tool_name, chain_id)` pairs.

### In-memory replay window and boot_nonce fail-closed

`ReplayWindow` is a `HashMap`-backed single-use tracker, held per `WalletServer` instance. It keeps a consumed nonce for its lifetime and one more day. It is not persisted across process restarts. The fail-closed-on-restart property comes from `boot_nonce`: a 16-byte `OsRng` value initialized once per process and never persisted. A nonce minted before a restart carries the old `boot_nonce` baked into its HMAC tag, so after restart the recomputed tag differs and the nonce is rejected (`HmacMismatch`). An empty post-restart replay map alone would accept a pre-restart nonce on first presentation, so the `boot_nonce` carries the restart check. No persistent counter exists, so no operator setting turns this check off.

A commit call checks the tag and the expiry before it takes the lock of the window, because the check reads the keyring. Under the lock it reads the clock once, checks the expiry again, evicts the nonces that expired a day or more before that same reading, and records its own. A consumed nonce that another call evicted has expired by then, so it is refused with `nonce.expired`. A consumed nonce that is valid again because the clock stepped back by up to a day is still in the window, so it is refused with `nonce.replayed`. An unreadable clock refuses with `wallet.clock_error` and records nothing. `stellar_mpp_charge_commit` checks the tag and the expiry once more at its entry, before it reads the state of the charge, and makes this call before it claims the charge. Its commit counts from the clock reading of this call.

### Key residency and rotation

The HMAC key is the profile's `mcp_nonce_key_alias` keyring entry, stored as URL-safe-no-pad base64 (platform keyrings accept UTF-8 passwords; raw bytes can fail on some backends). `NonceMint` holds no key bytes: every `mint` / `verify` lazy-loads the key into a `Zeroizing` guard for a single stack frame, copies the first 32 bytes into a `Zeroizing<[u8; 32]>`, and drops the intermediates immediately. `rotate_nonce_key` generates 32 fresh `OsRng` bytes, base64-encodes them, and atomically swaps the keyring entry; the CLI exposes this as `profile rotate-nonce-key`.

## Submit-layer network binding

A Stellar signature commits to a network: the SEP-23 `TransactionSignaturePayload` the signer hashes carries `network_id = SHA-256(network_passphrase)`, so the same transaction signed for two networks produces two different signatures. Nothing in the wire format records which network a signature was made for; it can only be recovered by re-deriving the payload under a candidate network id and checking the signature against it. The check lives in `crates/stellar-agent-network/src/signing/verify_binding.rs`; the endpoint check it rests on is `StellarRpcClient::endpoint_identity`.

The ordinary and authorized library entries use one signed-byte submission workflow.
`SubmitGrant<C>` retains the sealed checked chain; `MainnetSubmitGrant` is its Mainnet compatibility alias.
`RecorderSubmitGrant` carries either checked chain through the object-safe recorder.
Protected Testnet library submission works in both builds.
The genuine witness anchor transfers into the durable submission binding in both builds.
The detached restriction remains owned through the awaited outcome callback and drops on return or cancellation.

Caller timeouts must fit a monotonic deadline before recording, consumption or requests.
An unrepresentable timeout returns `validation.config_invalid` for component `timeout`.
Authorized `maxTime` conversion uses checked milliseconds and refuses overflow with `DeadlineTooFar`.
Timeout defaults remain unchanged.

### Ordinary submission order

An exposed intent requires a recorder before these checks.

1. A caller-declared mainnet network passphrase is refused with `network.mainnet_write_forbidden`. Zero RPC calls.
2. An RPC URL matching a known mainnet host is refused the same way. Zero RPC calls.
3. Check that the caller timeout fits a monotonic deadline.
4. Decode bounded, caller-supplied XDR and refuse malformed, muxed-contract, or legacy `TxV0` envelopes before a request. V0 has no SEP-23 tagged-transaction payload.
5. Ask the endpoint which network it serves and which protocol it runs (`getNetwork`), on the same client instance that will send.
6. Fetch the ed25519 signer sets of the accounts whose authority the transaction invokes in one `getLedgerEntries` call.
7. Verify every decorated signature under the network id the endpoint reported.
8. Compute the local hash and submission intent. Await the recorder once when supplied, using its bound-intent callback for exposed bytes.
9. `sendTransaction`, then poll `getTransaction`.

The reads in steps 5 and 6 share `PRE_SEND_BUDGET` (30 s) from the first read's start, clipped by an earlier send-by instant.
A read that exhausts that budget refuses with `network.pre_send_timeout`, whose message names the read. A signed simulation may already have reached the endpoint.
On authorized submission, an earlier signed send-by deadline ends the budget with `network.protected_authorization_refused`.
The caller's timeout starts after recording and bounds the send and confirmation poll in step 9.

### Authorized signing and submission

The four resolver requests accept a trailing checked-chain type parameter,
defaulting to Mainnet. Their context retains checked configuration identity;
envelopes, invocation facts and supplied proofs remain proposed work.
Construction performs no admission, endpoint probe, clock read or signing.
Intent and message receipts retain the same chain parameter and one-use ownership.
Classic, Soroban intent and message requests resolve on both checked chains.
Intent and message consumption produce receipts on both checked chains.
Classic transaction resolution and minting accept either checked chain.
Shared resolver admission and final checks accept protected Testnet contexts in both builds.
Descriptors retain their tool names and flags and use the checked actual chain,
including the toolset outer rule and both x402 payment descriptors.
Policy admission checks the protected body, both profile names, and enablement sequence,
then requires loader-checked protected scope on the context's chain.
The strict endpoint probe verifies that network and protocol before comparing
the exact redacted authority and normalized enabled and stored primary hosts.
Endpoint admission enforces its probe deadline before polling and before using
the answer, refusing with `EndpointUnavailable` once the deadline has passed.
`EndpointNetworkMismatch` also names a wrong protected-Testnet network report.
The returned endpoint identity retains the probed client's identity and protocol.
Captured policy authority keeps its profile, chain, digest, sequence and decision interval.
Fresh evaluation preserves account-floor denials and accounting errors under either authority.
Approval authority accepts Allow or RequireApproval; policy authority requires fresh Allow.
Witness admission uses actual-chain asset identity and protected threshold requirements.
Every supplied witness must bind the content, an independent provider host,
and the owner-signed oracle host, including witnesses supplied below threshold.
Final approval checks compare retained consent and operation identity before witness
scope, subject, kind and captured policy authority. Scope uses the checked actual chain.
The current-policy proof binds the receipt digest; an origin string grants no authority.
Envelope consent keeps signed expiry and governing TTL; canonical intent consent keeps execution expiry.
Message checks retain kind before subject and authenticated home-domain scope before record facts.
All final paths require matching audit profile and a representable age from zero
through 120,000 milliseconds. Older or future readiness returns `AuditStale`.
Classic and intent checks then require Agent role and the exact enrolled coordinate.
After existing final checks, enablement must match the context and signed primary host,
including the message path, which performs no RPC probe.
Host disagreement returns `EnablementHostMismatch` before other enablement comparisons.
Installation nonce, oracle host, fee cap, optional authorization TTL and optional
thresholds must then match the signed body, in that order, or return `EnablementMismatch`.
These checks do not mint, sign or submit.
Classic source checks require an unmuxed transaction source matching the signer.
The authoritative decoder normalizes operation-source overrides to their account key,
so matching muxed overrides pass; foreign keys refuse. M destinations retain their identity.
Resolver decisions and minted records use the consumer validated with that identity.
Intent payers must be Account addresses whose key matches the enrolled signer.
Intent network IDs remain SHA-256 of the checked context's actual passphrase.
Submit checks receipt profile before applying the shared actual-chain comparison.

The authorization module owns
[the sealing boundary](../../crates/stellar-agent-network/src/checked/authorization.rs#L19),
[one signature per Soroban intent](../../crates/stellar-agent-network/src/checked/authorization.rs#L40),
and [behavior without mainnet writes](../../crates/stellar-agent-network/src/checked/authorization.rs#L52).
These contracts cover private construction, observations, binding checks, expiry, and relinquished Soroban signing authority.
Checked classic submission accepts protected Testnet through the library in both builds.
Checked library message resolution, consumption and receipt validation work on protected Testnet in both builds.
The SEP-10 library can complete authentication on Testnet in both builds and on Mainnet with `mainnet-write`.

Claim compares operation identity even when both canonical intent digests are absent.
A missing, extra or different operation refuses before predecessor, authority and pin checks.
The claim transition durably permits only one use.

A consumption expectation contains retained bindings alongside recomputed content
and entries digests and fresh audit facts.
Constructing or cloning it is inert and grants no capability.
The existing locked ledger transition accepts open or claimed authority once.
A failed batch commits no prefix.

Binding or rebinding an enrolled signer on a profile with mainnet protections
requires the owner's seed to sign its identity binding.
The owner key must differ from the signer key. Binding revalidates the stored
identity record under the window-state lock before writing and zeroizes legacy
owner-entry bytes on drop.

The four full-mode classic CLI verbs and four classic MCP commits resolve
sealed authority before signing.
The library's software, hardware, and keyring implementations of `Signer` accept
typed transaction and Soroban payloads from
[`signing::payload`](../../crates/stellar-agent-network/src/signing/payload.rs).
Raw constructors reject mainnet while accepting standard Testnet, Futurenet, and custom networks.
Checked transaction construction binds the chain, transaction hash, signer key, and validity interval.
Checked Soroban construction binds the checked chain, signer, and validity interval in an opaque
`AuthorizedSorobanAuthPayload<C>`; `MainnetSorobanAuthPayload` is its mainnet alias.
Protected-Testnet payload construction and `AuthorizedSorobanAuthPayload::sign` work in both builds.
Without `mainnet-write`, no value of the `Mainnet` chain type can exist, so callers cannot construct mainnet checked payloads.

Transaction and Soroban signing check authority, then durably claim it before any signer callback, including public-key access.
The shipped signers check the authorized interval before key access and enforce the bound key.
Hardware and keyring signers check the interval again after blocking access, immediately before signing.
Software derives its key synchronously and checks the interval once before key access.
The authorized signing entry checks freshness again and verifies the returned signature.
A refusal after claiming retains spend because a local record cannot withdraw a produced signature.
Authorized CLI Ledger construction and public-key reporting use enrolled evidence without opening the device.
Signing opens and verifies the Ledger after the claim; an opening failure reports `signer_unavailable` and retains the claimed hold.
A device refusal during signing remains `sign_refused`.
The [payload contracts](../../crates/stellar-agent-network/src/signing/payload.rs)
and [transaction signing entry](../../crates/stellar-agent-network/src/signing/envelope_signing.rs)
define the checks and their errors.

`KeyringSignHandle` reads the seed through an entry in the registered default keyring store, either the OS platform keyring or a headless file store, to sign.
Lazy handles refuse empty or reserved coordinates before opening the store or checking the expected account.
Checked Soroban keyring signing runs the caller's check after the final interval check and retains its guard through signing.
Code running as the same OS user with access to that entry can read the seed directly.
Typed signing APIs enforce authorization within the library; the keyring entry remains the custody boundary.

Ordinary submission refuses a declared mainnet passphrase or known mainnet host before RPC.
The [authorized submit entry](../../crates/stellar-agent-network/src/submit.rs)
requires a sealed grant and independently checks its endpoint/client identity, transaction binding, and signatures on the grant's actual chain.
`SubmissionRecorder::pre_send_authorized` durably consumes authorization before `sendTransaction`.
Refusal after signing withholds submission; it does not establish that no signature exists.

Pending-approval attestations on standard testnet use version 4: the version 3 fields
(approval kind, creation time, and expiry) plus the approver, either the local
operator or the remote operator credential the listener verified. Every
standard testnet MCP commit requires `attestation_version = 4` with a
well-formed approver. Any other version, including retained protected consent,
verifies nothing on that path. Toolset grants keep their own versions.
`approval.attestation_invalid` covers missing coverage or a mismatched
subject. MCP reports failed approval proofs as `policy.approval_required`.

An inbox approve is bound to the page that rendered it. `approval_view_digest`
hashes, under `stellar-agent-approval-view:v1`, the nonce, the profile and
chain, the kind name, the kind's `approval_view_subject` (the subject its
attestation, grant or consent binds, after the stored terms are checked), the
process UID, and both lifetime fields. The detail pages of both inboxes carry
it. The local approve posts it with the request. The remote approve posts it to
the challenge route, which mints only for the digest of the current entry,
derives the challenge over it, and stores it with the challenge, so the
decision compares the digest the signed assertion commits to; a challenge
minted without a digest can reject but not approve. The decision seam refuses
an absent or different digest with `approval.presence_changed` before the
keyring read, the row and any store write, and the attester's still-pending
check refuses an entry replaced after that comparison with
`approval.presence_changed`. A same-user process that can write the pending store can
therefore replace an entry while a page is open, but the approve from that page
attests nothing, and a reload renders the replacement for review. The CLI
prompts for and attests one copy of the entry, and the mainnet ceremonies bind
their own consent view digest.

#### Mainnet presence consent

Core presence, attestation, pending witnesses, durable witnesses and receipt
inspection verify protected consent on the profile's actual chain in both builds.
The signed-policy loader retains checked requirements privately. Stored profile,
supplied profile and verified policy must agree on chain and protection.
An unbound policy supplies no protected consent. Signed bytes, receipt versions
and signature domains remain unchanged.

Public listener admission and
positive CLI testnet ceremony selection retain their existing boundaries.
`approve --yes` refuses protected testnet before inbox access with
`approval.presence_required`; standard testnet retains non-interactive approval.

Inspection validates retained passkey layout, HMAC and durable bindings even
after protection is disabled. Authentic retained testnet proof then reports
`VerificationUnavailable`; corrupt proof reports `AttestationInvalid`.
Inspection reads current signed credentials without advancing pins or creating
a witness. Ordinary clawback readers refuse passkey layouts; protected readers
reverify the receipt against the current policy and exact asset tuple.

Protected consent uses a version 5 attestation, or version 6 for a canonical
intent, with a mainnet passkey approver and a WebAuthn presence receipt. The
attester takes a `ConsentAuthorization`. A protected binding admits only an
authorization carrying a `VerifiedPresence` from
`verify_presence` and the current owner-signed policy. `Standard`
refuses on a protected binding, and on one without protection requirements, with
`approval.presence_required` before any key read, row, or store write.

A same-user process holding the attestation HMAC key can wrap a version 5 or version 6 record
around a user-verified assertion that its own localhost page obtains. A
misleading local page remains a risk. The owner seed admits approval
credentials, so signing the policy on a host where same-user code runs
exposes that seed.

User verification proves the authenticator's verification ceremony, not that the operator read or understood the transaction.
A compromised authenticator or browser, or operator error, can defeat consent.
The wallet does not certify authenticator hardware.

The relying party comes from the signed table of the verified policy, never from
a request or a profile setting. The table is `[protections]` or its older name
`[mainnet]`, never both. A policy without
`approval_origin` selects the relying-party ID `localhost` and the origin
`http://localhost:<port>` of the bound listener. A policy that signs
`approval_origin` and `approval_cert_spki_sha256` selects the origin's host as
the relying-party ID, exactly that origin, and the signed pin. One selection
feeds the challenge, the relying-party hash check, the origin check, the
`rp_id` of the challenge reply, and the `rp_id` of the audit row. The page
script passes that `rp_id` to the browser. No origin maps to another
relying-party ID, and no policy admits both forms.

The ceremony issues one challenge per pending entry under the policy that
`PresenceApprovalAuthority` loads from the persisted profile's owner key,
signed policy, pin, and enablement. `issue_presence` serves a
localhost listener and refuses under a signed origin with
`approval.presence_invalid`. `issue_intent_presence` takes the
listener and an optional classic intent. Issue and verification refuse an
intent for another chain or another record kind with
`approval.presence_invalid`. A localhost listener names its bound origin. A signed-origin listener names a `ListenerIdentity`, the policy
digest and pin captured from the policy it serves. When the current policy's
digest or pin differs, issue refuses with `approval.listener_policy_stale`.

Under a policy that signs `approval_origin`, the local inbox and a command's
consent page refuse to start, and every loopback challenge, page and assertion
refuses, with `approval.origin_signed_remote`. The consent routes of a
signed-origin listener load the current policy for each challenge and issue
it under the listener's `ListenerIdentity`. A same-pin policy re-sign after capture
refuses consent with `approval.listener_policy_stale` and mints nothing.
A changed pin fails the session gate first with redacted HTTP 404.
They attribute an inbox consent to the `serve-remote` surface with the mainnet
passkey approver. A rejection writes `approval_rejected_remote` with the
pseudonym of its passkey. It needs a fresh assertion over the entry's
challenge, verified as a consent assertion is; the session cookie and the
CSRF value alone decide nothing. The attester admits the `serve-remote`
surface only for a receipt that names a listener identity. After it reloads
the policy and before the row, it refuses every receipt whose listener
identity names a policy digest or pin other than the current policy's with
`approval.listener_policy_stale`.
The HTTPS listener verifies the served leaf SPKI against the startup identity before binding.
Mainnet and protected Stellar Testnet use this signed transport.
Prepared remote serving repeats admission of stored scope and configuration; standalone one-shot presence retains its admission snapshots through preparation and startup.
Startup rebuilds the actual TLS configuration from the supplied PEM bytes.
Live authorization retains the admitted chain, protection, profile, RP, origin and leaf pin.
Standard-testnet listeners refuse authorization after protection is enabled and require restart into signed mode.
Signed Host and Origin checks use the public authority, never forwarded headers or the backend port.
Policy credentials alone authorize login and actions; enrolled keys and profile allowlists grant no trust.
The store checks counters under its lock once after each verified login, approval or rejection.
Zero may follow zero; equal nonzero and lower login counts refuse with `webauthn_assertion_invalid`.
Approval and rejection counter failures use `approval.presence_invalid`.
Receipt re-verification and commit never update counters.
Policy signing and TLS replacement require a listener restart.

A ceremony without an intent under a localhost policy uses the legacy layout:

```text
challenge = SHA-256(
  b"stellar-agent-mainnet-presence:v1" ||
  random32 || lp(consent_request_id) || lp(approval_nonce) ||
  lp(profile_name) || lp(chain_caip2) || lp(kind_name) ||
  subject32 || lp(process_uid) ||
  u64be(entry_created_at_ms) || u64be(entry_expires_at_ms) ||
  i64be(policy_sequence) || policy_digest32 || policy_owner32 ||
  lp(b"localhost") || lp(expected_origin) ||
  u64be(challenge_issued_at_ms) || u64be(challenge_expires_at_ms)
)
```

A ceremony with an intent, or any ceremony under a signed origin, uses the
intent layout. It keeps the consent fields, adds the tagged intent digest and
the tagged pin, and binds the selected relying-party ID:

```text
challenge = SHA-256(
  b"stellar-agent-wallet/intent-challenge/v1" ||
  random32 || lp(consent_request_id) || lp(approval_nonce) ||
  lp(profile_name) || lp(chain_caip2) || lp(kind_name) ||
  subject32 || lp(process_uid) ||
  u64be(entry_created_at_ms) || u64be(entry_expires_at_ms) ||
  i64be(policy_sequence) || policy_digest32 || policy_owner32 ||
  tag(intent_digest32) || lp(rp_id) || lp(expected_origin) ||
  tag(cert_spki_sha256_32) ||
  u64be(challenge_issued_at_ms) || u64be(challenge_expires_at_ms)
)
```

`lp(x)` is `u32be(len(x)) || x`. `tag(x)` is `0x00` when `x` is absent and
`0x01 || x` when present. The intent digest is `ClassicIntent::digest()`. The
subject is the classic envelope subject, the x402 subject with its home
domain, or the trustline clawback opt-in digest; other kinds have no passkey
consent path. The challenge lives for the shorter of 120 seconds and the
entry's remaining life, on the monotonic and the wall clock, and verifies at
most once. `crossOrigin` must be absent or false, and `topOrigin` absent.

The consent page binds a view digest over the same consent fields. The legacy
layout hashes them under `stellar-agent-mainnet-consent-view:v1`. The intent
layout hashes them under `stellar-agent-wallet/intent-consent-view/v1`,
followed by `tag(intent_digest32)`. Given an intent, the page shows the intent
view in place of the envelope summary: the kind, the network, the source, the
payment, account, trustline or claim fields, the memo, the fee bound, and the
short policy digest. It shows no sequence number and no exact fee. For a
canonical record the command's ceremony and the inbox both pass the
authenticated stored intent and show the intent page; an envelope record
keeps the legacy page.

Verification runs the shared assertion primitive in
`stellar-agent-core::approval::webauthn`, beside the DER-to-compact low-S
normalization; the smart-account verification functions forward to both. The
primitive checks the type, challenge, relying-party hash, user
presence, user verification, the backup flag pair, and the ES256 signature over
`authenticator_data || SHA-256(client_data_json)` under the public key the
signed policy lists for the asserted credential ID.

The receipt keeps the consent request ID, the random input, the policy
sequence, digest, and owner, the expected origin, the issue, expiry, and
verification times, and the raw assertion. Its digest is SHA-256 of
`b"stellar-agent-mainnet-presence-receipt:v1"`, `u32(version)`,
`lp(request_id)`, the random bytes, `i64(policy_sequence)`, the policy digest
and owner bytes, `lp(expected_origin)`, the three times as `u64`, then `lp` of
the credential ID, authenticator data, `clientDataJSON`, and compact signature.

A legacy ceremony records receipt version 1, whose bytes and digest are the
layout above. An intent-layout ceremony records version 2. Version 2 adds
optional `cert_spki_sha256` and `listener_policy_digest` fields, lowercase
hex, both or neither, present exactly when the origin is HTTPS. Its digest
inserts `0x00`, or `0x01 || cert_spki_sha256_32 || listener_policy_digest32`,
after `lp(expected_origin)`. The stored origin is at most 267 bytes, the
length of `https://`, a 253-byte host, and `:65535`. Loading a receipt checks
its shape only: the version, the field pairing, and the origin form. A
version other than 1 or 2 refuses there.

A receipt verifies only under its own version's layout, and nothing converts
one version into the other. Verification derives the version from the policy
and the intent it is given and refuses a mismatch with
`approval.presence_invalid`. A version 1 receipt therefore refuses under a
policy that signs an origin. A signed-origin version 2 receipt must name the
current policy's pin and digest; a loopback intent version 2 receipt carries
neither identity field. In both cases, verification recomputes the challenge
with the selected relying-party ID and origin. `verify_receipt` passes no
intent; `verify_receipt_for_intent` names the intent a version 2 receipt binds.

The version 5 HMAC is the version 4 preimage under the tag
`stellar-agent-approval-attestation:v5`, with the approver tag `0x02` and the
length-prefixed credential ID, followed by the 32-byte receipt digest. The
store records version, approver, receipt, and blob together; the version 4
record methods refuse a mainnet passkey approver.

The version 6 HMAC is the version 5 preimage under the tag
`stellar-agent-approval-attestation:v6`, with the canonical intent digest in
the subject slot. An inbox entry records its subject kind: `envelope-text`,
the default that the file omits, or `intent-digest` on a payment, claim or
trustline. Version 5 verifies only an `envelope-text` entry, and version 6
only an `intent-digest` entry. No layout falls back to another, so an edited
kind selects no layout or a tag that the stored blob fails. An intent ceremony
on an envelope entry, or an envelope ceremony on an intent entry, refuses with
`approval.presence_invalid`.

An intent witness verifies the version 6 blob over the intent digest, the
governing decision, and the receipt that binds the intent. The decision
requires approval for the profile, the chain, and the current policy digest.
Its governing lifetime equals the signed lifetime. Consent is the receipt's
verified time. Execution expiry is consent plus the smaller of 900,000
milliseconds and the governing lifetime. The witness requires
`created <= consent < waiting_expires` and `consent <= now < execution_expires`,
and applies no pending-expiry check. Restarts recompute both clocks from
signed inputs. An envelope witness reports its signed expiry as execution
expiry.

Before the row, the attester rechecks the locked entry's nonce, kind, uid, and
both lifetime fields against the challenged snapshot, recomputes subject and
challenge, requires the current policy to equal the challenge's policy by
sequence, digest, and owner, and checks both deadlines again after the keyring
and audit waits. The commit witness repeats the receipt checks without the
browser session or the monotonic clock: version 5 for an `envelope-text` entry or version 6 for an `intent-digest` entry, the mainnet passkey
approver, the HMAC, the raw assertion under the current signed key, the
challenge recomputed from the stored record, `issued <= verified < expires`,
`expires <= entry_expires`, at most 120 seconds of challenge life, and
`verified <= now`. The witness binds the receipt digest and the policy digest,
and authorization requires the policy digest to match the policy it resolves
under (`approval_policy_mismatch`).

The authority loads the policy with `PinMode::Advance` at challenge issue, so
an observed credential removal cannot be rolled back through wallet commands,
and with `PinMode::CompareOnly` at the witness. An admitted request takes the
policy guard before the inbox lock and reuses that guard for later reads.
Consent commit runs after releasing the inbox, writer and admission.

No command waits for the owner while it holds the inbox lock. `approve` releases
the inbox before its question and its passkey ceremony. `approve` and the
confirmation of a protected write load the attestation key before they take the
policy guard and the inbox lock. The approval page releases the inbox for that
load and keeps only its shared policy guard. After the wait they read the
entry again and run every check on it. An entry whose view digest differs from
the shown one refuses with `approval.presence_changed`. A key that is rotated
between the load and the row refuses at the commit.

Some keyring reads stay under the inbox lock: the policy load through a held
guard, the protected-origin check, the evidence precheck, the consent completion
and the audit anchor. The witness and x402 load the attestation key only for a
recorded approval, so a caller cannot measure whether one exists.

The `approval_attested` row of protected consent carries `mainnet_presence`:
the credential fingerprint, the challenge and receipt digests, the policy
digest and sequence, the relying-party ID and origin, the UP and UV flags, the
signature counter, and the verification time.
Localhost receipts record counters without enforcing them.
Signed-origin login and decisions enforce durable counters; zero may follow zero.
Counter enforcement does not guarantee clone detection.

Without a signed approval origin, mainnet and protected Stellar Testnet profiles use the localhost passkey page for local consent.
Both builds support this consent without granting transaction-signing authority.
Protected-testnet remote selection uses the verified current policy's signed origin and the shared protected remote admission checks.
Mainnet signed-origin consent retains its HTTPS listener.
Headless consent on a local protected profile requires operator-open mode. Local protected consent refuses `--yes` and `--no-open`. Mainnet remote consent requires a signed approval origin.
For mainnet with a signed approval origin, the HTTPS listener serves consent using an owner-pinned credential.
The CLI prints the signed approval link without opening a browser or requiring a display.
Direct CLI confirmation runs only for RequireApproval, including Ledger signing.
Allow signs under policy authority without a summary, pending approval, or consent row.
The page binds its rendered view digest to the current entry and signed policy
before issuing a challenge. Challenge and assertion requests require the
session cookie, per-nonce CSRF header, and origin-scoped session proof.
A challenge is consumed before assertion decoding, including on failure.
The one-shot listener returns a sealed proof to the command; the inbox consumes
it through the shared decision path. Both paths reload authority after waits.
The command waits until pending expiry; each challenge lasts at most 120 seconds.
Effective profile requirements select protected local consent without changing the chain in displayed facts, intents, receipts, hashes or attestations.
The context checks its public chain against its private profile-derived requirements.
Protected SAC views require a checked matching policy and its signed contract fee cap.
Standard testnet retains the default cap when no signed cap exists.

Both local listener entries verify profile, policy, enablement and credentials before binding or creating a token.
One-shot admission also checks the stored entry and presented intent.
Subject kind, actual chain and policy must agree; rejected and consumed requests refuse as changed before bind or token creation.
Protected listeners bind both loopback families on one port and share a session.
Standard inboxes retain one loopback listener.
The localhost listener uses its exact bound port as the assertion origin.

Value-consent admission reads normalized recovery provenance without reserving evidence.
On standard profiles it also inspects authenticated durable origin; protected profiles use their durable admission and completion checks.
On approve, requester authentication precedes consent-origin inspection and protected remote refusal.
Retained protection, passkey/publication evidence, v5/v6 layout or an intent subject prevents ordinary consent after protection is disabled.
On standard profiles it also reads the stored profile file and refuses with `approval.presence_required` once that file selects protection.
Read errors and unavailable origin inspection refuse before key acquisition, consent rows or stored-blob responses.
Unattested standard clawback retains its existing compatibility path.
Protected decisions delegate persistence and completion to the shared consent owners before they answer.
Authenticated local revoke discards its challenge; failed browser authentication leaves challenges intact.
Local rejection and eligible inbox revocation keep their existing operator authority.
GC cannot collect protected or retained-protected value tombstones using only the ordinary spent floor.

Operator approval status remains independent of agent-policy evaluation and available while halted in both builds.
MCP approval status keeps its read-policy evaluation.
Both use the shared snapshot without persisting expiry, consuming authority, renewing deadlines or writing consent, revocation or policy-pin state.
Credential enrollment admits persisted protected profiles on both chains before enablement.
The signed-origin listener uses the canonical policy origin and its explicit TLS paths.


### Endpoint identity before the first signed read

The submit layer's check covers the bytes it sends, but the values in those bytes are read earlier. The fee, the source sequence, and the claim entry are signed. The account views and the reservation reconcile shape the policy decision. The classic paths therefore read and send through one client and check its endpoint first:

- CLI `pay` and `claim` in every stage that reads, sponsored `accounts create`, `trustline`, and `pool init` build one `StellarRpcClient` per run. Its endpoint check runs immediately before the first request whose answer feeds a signature or a policy decision, and the send goes through it.
- The MCP prepare tools `stellar_pay`, `stellar_create_account`, `stellar_trustline`, and `stellar_claim` refuse mainnet profiles at entry in builds without `mainnet-write`. They return `network.mainnet_write_forbidden` before endpoint requests, key access, or state writes. On testnet and in builds with `mainnet-write`, they check their client before its first read. The commit tools check the client they submit with before the sequence read, so the check is the first request on it.
- `--sign-only` checks only when it decodes the envelope and reads the accounts its gate needs. It makes no request for an envelope it cannot decode. A `pay` or `claim` envelope with a contract call that is not the verified payment is refused before any request, with `validation.contract_payment_invalid`, or with `validation.contract_payment_memo_unsupported` for a transfer with a memo.
- A `pool init` resume makes no request when the profile already holds the pool or the checkpoint records its completion. Every other resume checks before its first read, whether or not it sends.

Checks that need no request keep their place ahead of the endpoint check: argument, keyring, and profile validation, envelope decoding, the structural mainnet refusal, and the relayer refusal. The `pool init` audit pre-flight and the forced approval of a toolset-gated MCP pay commit without `approval_nonce` need no request either and come first. The payment asset and amount are validated before any request on the full CLI `pay` pipeline, on `stellar_pay`, and on every `stellar_pay_commit` route. On the full CLI `pay` pipeline, `--fee` is checked after the reconcile.

Every refusal that follows a read comes after the endpoint check. Those are account and claim-entry errors, policy denial, approval refusal, rebuild divergence, the audit pre-flight, a malformed nonce, and the chain, fee, asset, and amount checks. The reservation reconcile and its settlement come after it too. A CLI `claim` or `trustline` refused at the early check carries no preview.

The cross-check witness uses `oracle_provider_url` and checks its endpoint identity
before reading. The oracle must serve the primary's chain.
On mainnet the owner-signed policy table, `[protections]` or its older name
`[mainnet]`, never both, binds both endpoints:
`endpoint_host` the primary and `oracle_host` the oracle. `profile
enable-mainnet` stages each as `normalize_endpoint_host` returns it.
`verify_enablement_bindings` refuses a stored or merged `oracle_provider_url`
that is absent or names another host, with `on_disk_oracle_host` or
`merged_oracle_host`, as it refuses the endpoint host with `on_disk_host` or
`merged_host`. The resolver accepts a witness only when the normalized host
of its authority equals the signed `oracle_host` and differs from the
primary host; the profile's oracle URL alone never admits a witness. Of the
witness inputs, the owner signs the oracle host and the per-asset
`cross_check_thresholds`. For an asset the signed table names, the profile
threshold can only lower the amount that requires a witness. For an asset the
signed table does not name, XLM and its SAC use 1000 XLM, and every other
asset has no threshold and refuses. The oracle URL's scheme, path, and credentials and
the `providers.oracle` record stay unsigned profile fields. The oracle host
enters the policy fact through the document digest, as the approval origin
does, so neither the enablement nor the policy fact layout lists it.
`CheckedWriteContext::oracle_client` first requires the `EnablementRecord`
to name the selected profile. The snapshot's oracle URL must then normalize
to `EnablementRecord::oracle_host()`. Another profile, absent URL or different
host refuses before client or credential access with
`network.protected_authorization_refused` and the precondition
`witness_oracle_unbound`. After this binding check, the write-evidence constructor
checks protected provider records before credential reads or client construction.
Provider, URL and credential failures retain their runtime error codes.
On mainnet the reconcile pass, `tx receipt clear`, and the recovery endpoint
pair get their clients only after enablement verifies. `tx receipt clear`
does the same for a protected testnet target. For `tx status`, enablement
gates settlement, recovery, and the settlement oracle client, as the
settlement paragraph below states. Unsettled hash lookup still constructs the
primary client, while a selected protected target consumes cached state
without sending a primary transaction request.
Identity and reads
share a 15-second attempt deadline. Transport read failures retry up to three
attempts, seven seconds apart. Disagreements, identity or credential refusals,
invalid answers, and elapsed deadlines never retry.
The MCP dispatch gate reconciles reservations on a client of its own.
On the CLI, testnet reservation reconciliation uses the primary client for ordinary exposures only. Checked recovery requires matching evidence from the primary RPC and settlement oracle for mainnet attempts and testnet attempts opened under protection, and runs only while the profile is protected.
The legacy reconciliation pass sends no chain request on mainnet, and none for a testnet hold that `settle_reservation` classifies through `PersistedWindowStore::classify_exposure` as protected or ambiguous; it can expire accounting locally and otherwise keeps those reservations pending.

Mainnet settlement requires verified profile enablement before reconciliation, recovery, release, receipt clear, or any terminal decision.
Clients must come from the verified profile's bound hosts; the recovery driver itself does not authenticate host selection.
CLI value verbs verify enablement before building their client and reconciling.
After reconciliation they reload policy, refusing any changed policy digest.

CLI status and receipt clear first select the target from authenticated state, then check enablement for targets opened with protections.
The check loads signed policy without advancing its pin.
It treats a verified policy without a protections table, `[protections]` or its older name `[mainnet]`, as disabled.
An owner or policy load failure counts as disabled only when the installation has no enablement nonce; otherwise that failure refuses before client creation.
Status skips settlement for a protected testnet target when the current profile is standard.

MCP dispatch uses its startup clients.
Settlement on a protected profile requires the startup context, verified policy, enablement record, profile directory, and a successful freshness check.
MCP status skips settlement for a protected target when the current profile is standard; other targets use the dispatch readiness rule.
Disabled settlement leaves status available without recovery; readiness errors refuse with their own code.
Receipt clear requires enablement and returns `profile.protections_enablement_invalid` when absent; load or verification errors keep their own codes.

`CheckedWriteContext<C>` holds a validated disk snapshot and a chain type that callers cannot forge.
It requires the supplied chain, protection setting, endpoint URLs, and credential bindings to match that snapshot, and the passphrase to be canonical for the chain.
A mismatch returns `validation.config_invalid` with reason `disk_view_mismatch` on testnet.
Mainnet logs the mismatch at WARN and returns `network.mainnet_write_forbidden`.
Other fields retain their disk values.

`NetworkContext::testnet_write` accepts explicitly selected, nondefault protected
Stellar Testnet profiles in both builds. Endpoint override flags refuse even
when the supplied URL equals the stored URL. Standard Testnet uses ordinary
`NetworkContext`. The mainnet entry delegates to the same implementation;
its marker has no values without `mainnet-write`, and construction refuses.
Construction reads configuration only. Consumers still probe endpoint identity
before data requests. A snapshot grants no policy approval, current enablement,
signer authority or write admission. A second construction detects configuration drift. An existing context
retains its original snapshot.

An MCP commit's early check refuses without consuming the nonce. The commit reads the clock for the nonce's expiry after the check, so the check's time counts toward that expiry. A refusal by the submit layer's own check comes after the nonce is consumed.

### Cross-check witness

Each witnessed stage compares the entries its decision read on the primary.
The witness follows the policy decision and fee-cap check.
On protected profiles, CLI pay, claim, and sponsored create check audit
readiness before witnessing and staging. On standard testnet these commands and
the MCP classic commits witness before the audit pre-flight. CLI trustline and pool init witness after their
pre-flight and before the signer load that sends.
Pool init permits its fresh funder identity load and checkpoint recovery before
the witness. Recovery includes seed and receipt settlement writes.

| Stage | Compared entries | Value |
|---|---|---|
| MCP `stellar_pay_commit` | Payment observations below | Source debit leg |
| MCP `stellar_create_account_commit` | Source account | Starting balance in XLM |
| CLI `pay`, full pipeline | Payment observations below | Source debit leg |
| CLI `pay --sign-only` and `--submit-only` | Payment observations below | Source debit leg |
| CLI `claim`, full pipeline | Source account, record, trustline (below) | Unvalued |
| CLI `claim --sign-only` and `--submit-only` | Source account | Unvalued |
| CLI sponsored `accounts create` | Sponsor account | Starting balance |
| CLI `trustline` | Source, source trustline for the asset, issuer presence and flags | Unvalued |
| CLI `pool init`, every send | Funder, absent channels | Unvalued |
| MCP `stellar_trustline_commit` | Source, source trustline for the asset, fresh issuer flags | Unvalued |
| MCP canonical `stellar_claim` | Source, complete claimable record, issued-asset trustline unless the source is the issuer | Unvalued |
| MCP `stellar_claim_commit` | Source, fresh claimable record, current issued-asset trustline unless the source is the issuer | Unvalued |

Payment observations cover the source account and destination presence, home
domain, and flags. They also cover the SEP-29 flag when read and the source
trustline for an issued send asset. Staged payments use the decoded envelope.
They read the SEP-29 flag only for a memo-less envelope paying a plain G account.
For a C address they cover the source account, the trustline the payer needs, and
a simulation of the transfer.

A full claim compares the source account and the complete claimable-balance
record. For an issued asset, it also compares the source trustline, unless the
source issues the asset. An issuer has no trustline for its own asset, so
neither endpoint is asked for one.

The source debit leg is the send amount of a payment or strict-send path
payment, and the send maximum of a strict-receive path payment. A muxed staged
source or destination is witnessed on its G account. `--build-only` signs and
sends nothing, so it has no witness. An envelope the staged decoder cannot
classify has none either.

The classic witness covers CLI `pay`, `claim`, sponsored `accounts create`,
`trustline`, and every sending `pool init` path. It also covers MCP
`stellar_pay_commit`, `stellar_create_account_commit`, `stellar_trustline_commit`,
and `stellar_claim_commit`. The x402 payment tools `stellar_x402_create_payment`
and `stellar_x402_authenticated_payment` are covered by a second simulation on
the oracle: before the payer signs, the oracle simulates the same unsigned
transfer, and the answers are compared. The mainnet x402 witness binds the
expected transfer and payer. It uses the signed policy's threshold, which a
profile threshold can only lower. Opaque staged envelopes and the SEP-43
signing tools remain uncovered.

The source comparison covers existence, sequence, native balance, subentry count,
net sponsoring, selling liabilities, and four authorization flags. Net sponsoring
is the entries the account sponsors minus its own sponsored entries. Every field
requires exact equality; a change between reads refuses and requires retrying the action. A trustline
comparison covers existence, balance, limit, and raw flags. Only an absent
destination account counts as absent at the pay sites. Trustline issuer reads
also distinguish absence from errors; any other failed read
refuses with its own code, so a transient primary failure is never compared as
an absence.

One oracle request reads every distinct key. The comparator associates answers
by returned key XDR and validates each entry's embedded identity.
Duplicate, unrequested, malformed, or inconsistent entries refuse as
`network.witness_unavailable`. The witness records the oracle authority, ledger,
SHA-256 digest of compared inputs, and entry kinds. The pending audit row
preserves this evidence. An endpoint report alone writes no outcome row for the submission.
Checked recovery appends the `operation_transition` audit row before committing the decision and aborts on an append failure.
Only the receipt projection can remain pending after the commit.

The chain enforces sequence, source balance, trustline existence, authorization,
and limits; credit-payment destination existence; account-creation destination
absence; the fee bid; and time bounds. An included transaction that fails an
apply-time check can still cost its fee.
The witness compares the original source account, destination identity,
and SEP-29 inputs before signing. A matched balance floor supplies a separate
observed source read with retained reservations for policy evaluation.
Warnings for unexpected SEP-29 `config.memo_required` values report the value length and entry kind without including the returned bytes.

A skipped or not-required outcome supplies no full oracle witness comparison.
The [protected bound-payment requirement](../protocols.md#x402-v2-exact-stellar-payer-side) still
requires a ledger observation below threshold.
With an oracle configured, a memo check requires comparison even below threshold.
Protected missing asset thresholds refuse before this memo rule.
Write-evidence producers use `OracleEndpoint::from_context_for_write` to enforce
the build guard, context agreement, protected URLs, and provider attestations
before credential reads, client creation, or RPC requests.
Without `mainnet-write`, actual mainnet write-evidence entries refuse before effects;
this guard permits protected testnet.
`OracleEndpoint::from_context` serves internal read-only outcome recovery without
the write guard.
Reconciliation of an ordinary testnet reservation reads the primary alone. The legacy reconciliation pass sends no chain request for a mainnet reservation or for a testnet one whose exposure is protected or ambiguous. Checked recovery runs only while the profile is protected, and its driver requires matching primary and oracle evidence for mainnet attempts and testnet attempts opened under protection. Accounting expiry remains a separate step.

### Classic fee cap

The covered stages check the per-operation fee against
`classic_max_fee_per_op_stroops` before obtaining a witness.
CLI `pay` and `claim` check the cap in the full pipeline, `--build-only`,
`--sign-only`, and `--submit-only`. On protected profiles, both check it only
in the full pipeline. MCP pay, create-account, trustline, and
claim check it in both prepare and commit. CLI sponsored `accounts create`,
`trustline`, and every sending `pool init` path also check the cap.
The total contract transfer cap replaces this cap for a payment to a C address.
Opaque, fee-bump, and multi-operation staged envelopes remain outside this
coverage. The SEP-43 transaction tools check a wallet-paid fee in their
effects gate.

The checked fee is the resolved auto-selected, explicit, profile, or
built-in default fee, or the fee decoded from a presented or staged envelope.
A fee equal to the cap passes. A fee above it refuses with
`fees.percentile_exceeds_cap`, whose text names the fee's source and the cap that
decided. That cap is the profile's, the signed policy's, both when they are
equal, or the fee of the approved request when it is below them.
On a protected profile, `check_classic_fee_cap` requires a stored cap,
refusing with `validation.classic_fee_cap_required` when unset;
`profile init --network mainnet` writes `10000`. The fee is not witnessed: the
chain charges at most the bid.

`pool init` passes the per-operation fee to the builder, which multiplies it by
the operation count, three per channel. A fee whose total does not fit the
transaction's fee field refuses with `validation.fee_total_overflow` before the
fresh checkpoint or signer load. The pool crate checks the same total before
building the sandwich. A sending resume checks its fee before retiring an attempt.

Signed write, commit, and SEP-43 fee checks call `select_signed_classic_fee_cap`
or `check_classic_fee_cap_signed`. On protected profiles, they require a signed
classic cap even when the profile sets `classic_max_fee_per_op_stroops`, refusing
with `validation.classic_fee_cap_required` when absent. When both exist, the
smaller value applies and a higher profile value warns. On protected profiles,
unsigned MCP preparation requires a verified policy before building an envelope.
Only standard profiles can call `check_classic_fee_cap_signed` without a signed
cap; it then uses the stored cap if present.
`sep43_fee_check` calls `select_signed_classic_fee_cap` before narrowing `per_op`
to `u32`, so wide fees cannot bypass a cap. Its protected branches are
unreachable from the tools, whose sequence refuses protected profiles first.
Trustline envelope commits check fees once: standard requirements select the
early check before source reads and policy; protected requirements select the
late check after successful policy and required attestation, before nonce
parsing, rebuild, witness acquisition, and audit readiness. Both stages use the
same signed-cap owner.
The enabled-policy minimum requires its signed field. The resolver independently evaluates the bound action.
Its fee-check failure becomes `network.protected_authorization_refused`.
All four full-mode CLI verbs pass numeric `total_fee_stroops`, equal to unsigned
`tx.fee`, to policy evaluation on both networks. `pay --build-only` and
`claim --build-only` pass it too, so `minimum_reserve` gates the fee of the
envelope they return.

### Endpoint identity is authoritative

The declaration states which network the caller intends; the probe states which network the endpoint is, and the second decides. Transport failures are retried with bounded exponential backoff under the caller's own deadline, the pre-send budget inside a submission, using the retryability classification of `sendTransaction` with two exceptions. An answer whose JSON does not deserialize, such as one without `protocolVersion` or with a value of the wrong type, is not retried. The endpoint answered, and a retry would only spend the deadline on the same answer. A body that starts with neither `{` nor `[`, such as HTML or an empty body, is a transport error in `jsonrpsee` and is sent up to five times. These requests are reads; neither send path retries such an answer to `sendTransaction`. A passphrase mismatch is a verdict rather than a transport fault and is not retried. An HTTP 401 or 403 answer is not retried either: the endpoint refused the request's credential, and the same request gets the same answer. `get_health_within` and `fetch_account_signers` share this classification. The probe is fail closed: it never falls back to the declaration.

The outcomes, in the order the check reaches them:

- endpoint answers HTTP 401 or 403: `network.rpc_credential_refused`, not retried, with the status and the endpoint's authority
- identity not established within the check's deadline, or an answer that does not deserialize: `network.endpoint_identity_unavailable`; inside a submission, a probe the pre-send budget cuts reports `network.pre_send_timeout` instead
- ordinary submission sees the mainnet passphrase: `network.mainnet_write_forbidden`
- endpoint reports a different network than the caller declared: `network.endpoint_network_mismatch`
- protocol version outside the supported range on a protected profile probe: `network.unsupported_protocol_version`

The [supported-protocol rule](../cli-reference/index.md#submit-layer-network-binding) distinguishes profile-aware and compatibility probes.
Read-only recovery checks enforce the protected protocol range on both networks in both builds.

CLI and MCP profile-aware probes carry effective requirements to the shared client validator. MCP preserves the caller's absolute deadline through its adapters, including an expired deadline. An ordinary MCP context still refuses a mainnet endpoint after its answer. Endpoint evidence grants no signing authority.

The probe runs on the client instance that will carry `sendTransaction`, not on a fresh one, so the identity that was established is the identity of the connection the transaction goes out on.

### Endpoint readiness before the account read

In builds without `mainnet-write`, the four classic MCP prepares, their commits,
and both x402 payment tools refuse a mainnet profile at entry with
`network.mainnet_write_forbidden`, before any endpoint request.
On standard testnet and in builds with `mainnet-write`, classic MCP prepares,
classic MCP commits (identity probe before operation lookup, then shared
readiness after lookup so retained replays need no readiness), classic CLI value
verbs, and both x402 payment tools (before SEP-10 and window admission) run the
shared `operational::operational_check` on the same primary client after the
identity probe, before the first operating-account read, SEP-10 exchange, or
signing work.

CLI mainnet `pay`, `claim`, and sponsored `accounts create` check readiness before reservation reconciliation.
After reconciliation, the verified-policy reload, and `classic_start`, they take
a fresh readiness deadline and check again. The fee read in `pay`, the
balance read in `claim`, and the sponsor and fee reads in `accounts create`
follow that check. Keyring waits in those preceding
steps consume none of the fresh budget. All four CLI mainnet verbs also re-check
readiness after operator consent, immediately before authorization minting, and
pass that checked report to `submission_observation` (which requires a checked
report and takes no unused primary client parameter). Canonical rebuilds also
check readiness before rereading the source account.

Classic MCP commits likewise enforce a fresh `operational_check` immediately
before signing (`submission_record.rs`) and pass that checked report to
post-mint `submission_observation`, bounding the optional oracle read to the
earlier of two seconds and half the remaining authority lifetime. Both x402
tools also run a later shared `operational_check` inside `stellar-agent-x402`
(replacing the legacy standalone health read) under their cumulative 30-second
preparation budget before minting or signing.

The check reads `getHealth` under the caller's deadline and refuses a status
other than `healthy`. It then reads the latest ledger through `getLedgers`,
with up to three attempts on timeout or transport failure. Each attempt is bounded
by the earlier of that deadline and `LEDGER_READ_TIMEOUT`, 2 seconds from its
start. Pauses before retries are 250 ms and 500 ms. Both `getHealth` and
`getLedgers` use the shared pre/post-await deadline helper
(`Instant::now() >= deadline`), so an answer arriving at or after the exact
deadline refuses. The check requires each pause to fit before the caller's
deadline and checks the deadline again after the pause. If the deadline has
passed, it returns the refusal from the preceding attempt without starting
another. JSON-RPC error answers, decode errors, close-time validation
failures, and HTTP 401/403 are not retried. `operational_check_single` reads the ledger at most
once.

The check accepts the answer under the rule the window store applies to the
same read. Last it reads the host clock. A close time more than
`MAX_LEDGER_CLOSE_LAG`, 60 seconds, behind the host clock means a stalled
endpoint, a stalled network, or a lagging host clock. A close time more than
60 seconds ahead means a skewed host clock.

An endpoint refusal is `network.endpoint_not_ready`. Its reason names the
status, the failed read, or the ledger and its lag, and never the endpoint
URL. Every `getLedgers` read refusal in the retry loop names the attempts
made, including timeouts, transport failures, JSON-RPC error answers, and
decode errors. Close-time validation after the loop names no attempt count.
A close-time lag refusal names the ledger and its lag. A host clock that
cannot be read refuses with `wallet.clock_error` instead.

Each classic MCP prepare's source-account reads share the readiness check's absolute deadline. CLI source-account reads on protected profiles, `claim`'s source-account read on standard testnet, and `trustline`'s issuer and source reads on every profile also use the readiness deadline (CLI account reads of `pay` and `accounts create` on standard testnet and unbounded final resolver reads remain outside that deadline). For CLI `pay`, `claim`, and sponsored `accounts create` on protected profiles, this is the fresh deadline after `classic_start`. A read still running at that deadline refuses with `network.endpoint_not_ready`. On MCP prepares, the sequence catch-up after a confirmed submit ends its wait at that deadline and keeps the last account it read. CLI mainnet canonical rebuilds share a fresh deadline between readiness and their source-account read; MCP canonical commits share their entry readiness deadline across entry probe, entry readiness, and the rebuild's source-account read with sequence catch-up. The account read follows the check on the same client. So the sequence the envelope is signed against is at least as fresh as the ledger the check observed. The MCP prepare result carries that ledger as `operational`. The CLI mainnet summary of a canonical record renders the stored intent and has no ledger line. The summary of an envelope record names that ledger. A stale endpoint therefore refuses before the summary and before the presence ceremony. On testnet and mainnet, matched floors on CLI `pay`, `claim`, `trustline`, and sponsored `accounts create` add a readiness check and observed source read under their own readiness deadline.

Each CLI mainnet verb acquires the audit writer in its build, before the summary. A writer another process holds therefore refuses with its own code before the operator is asked to confirm. The build drops only the handle the acquisition returns. The writer registry keeps the writer and its lock held through the presence ceremony.

### Provider credentials on the RPC client

A provider record selects a keyring credential and where to send it for one endpoint role ([Provider credentials](../profiles.md#provider-credentials)).
Loading the profile reads no credential; building a client reads it only when that client's URL exactly matches the configured URL for the role.

- A different URL gets no credential, including CLI overrides and agent-supplied URLs.
  An agent therefore cannot forward a provider key to another endpoint.
- CLI `balances` and `fees stats` use the primary provider credential only when `--profile` or `STELLAR_AGENT_PROFILE` names a profile.
  Without a name they use a standalone client without credentials.
  Profile-based classic reads, classic CLI and MCP transactions, and x402 primary clients use the primary role's binding.
  MCP fee overrides must pass origin validation and still satisfy exact URL matching before receiving a credential.
  Cross-check witnesses use the oracle role's binding.
  Friendbot funding, smart-account, DeFi, and MPP clients carry no credential; the SEP-43 effects check and submission use the primary role.
- The value goes from the keyring into a `Zeroizing<String>` and from there to the transport. A header value is marked sensitive, so its `Debug` form hides it. A query or path placement interpolates the value into the transport target; the client's `url()` returns the configured URL without it.
- `StellarRpcClient` implements neither `Debug` nor `Clone`, because the inner transport prints its target URL.
- Every error the client builds from transport or server text replaces the stored value and the form it sends with `[redacted]` before the URL scrub. For a header value with a scheme prefix, the token after the first space is replaced too when it holds at least 8 bytes. The `error` field of a simulation answer gets the same scrub. A value the server splits, truncates, or re-encodes is not caught.
- The transport's own copies of the value, in the header map and the interpolated target, are not zeroized and live until the client drops.

The reserved-entry rule keeps a credential reference off the entries of the wallet's own keys, so an edited profile cannot make the wallet send a seed or HMAC key to an endpoint. It compares the reference with the wallet key references of the profile being loaded, taken from the merged profile and from the file alone, because a standard testnet overlay can replace `mcp_signer_default`:

- The ASCII-lowercased `account.service` must differ from that form of every wallet key reference. The Windows store names an entry by joining account and service with a `.`, and both may contain one.
- The service must differ, ASCII case-insensitively, from every wallet key reference's service, which covers accounts derived from that service.
- No `.`-separated part of the lowercased `account.service`, trimmed of spaces, may start with `stellar-agent-` unless it starts with `stellar-agent-rpc-`.
- `service` and `account` hold only printable ASCII without leading or trailing spaces, so no store can fold a non-ASCII letter onto an ASCII name.

The `stellar-agent-` namespace is always covered. A wallet entry with a custom name is covered only as long as the file still names it, and only for the references of the profile being loaded.

`release_max_level_info` keeps `tracing` events above INFO out of release builds. Records from the `log` facade, such as keyring-core's, pass through the `tracing` bridge and are filtered at runtime. A test drives a credentialed identity request with every `tracing` level enabled, the `log` bridge installed, and no redacting formatter, for each placement, and asserts that no log line holds the value. It covers debug builds over HTTP/1.1.

### Retries, deadlines, and failover

The identity check, the signer-set fetch, and `sendTransaction` share one retry policy:

- Up to 5 attempts.
- After failed attempt n, counted from 0, a random sleep in `0..=min(8 s, 500 ms × 2^n)` precedes the next attempt. The four sleep caps are 0.5, 1, 2, and 4 s.
- Each attempt and each sleep ends at the deadline of the invocation that started it. A sleep that reaches the deadline ends the retries with the last error.

Two retry scopes are distinct, and only the first exists. Inside one submission, the retry combinator wraps `sendTransaction`, and the submit layer reads the send status itself. A `TRY_AGAIN_LATER` answer means the endpoint did not take the transaction, so the same bytes are sent again under the backoff while the earlier of the send-by instant and the send deadline has not passed. An end without a resolved status records the submission as sent with an unknown outcome. Every transport failure on send becomes `TransactionSubmissionFailed` with the `No status yet:` marker, an `ERROR` answer with a result the same variant, and one without a result `MissingError`; the send classifier retries none of them. An HTTP 500 on send therefore ends as one send and an unknown outcome, which `a_transport_failure_after_the_record_returns_the_timeout_shape` pins with an exact send count. The combinator also covers `TransactionSubmissionTimeout` and `JsonRpc`, and its own tests drive those. A submission with a send-by instant checks it before every send attempt, and a backoff sleep ends at it. Before exposure and before the first send, expiry reports `NotSent`. Cleanup attempts receipt removal, a failed row closing the pending row, and release of windowed reservation entries. Total-budget debits stay charged. Approval remains unspent; a used checked-chain authorization stays used.

An attempt is exposed for refusal handling once a send starts or an
`ExposedIntent` exists, with or without a durable intent identity.
For either intent form, the submit wrapper converts `NotSent` to `Rejected`.
The wallet recorder also retains a direct `NotSent` report for an envelope
it marks exposed.
A refusal keeps any recorded receipt, open pending row, reservation and spent approval.
Deferred or failed approval consumption remains owed.
An attached operation ends as `SentOutcomeUnknown`.
When expiry prevents a resend, `TransportAfterSend` retains the same state
and the refusal carries the earlier send's transaction hash.

The deadline prevents a new `sendTransaction` attempt.
It does not revoke signatures or prove that they remain private.
Soroban address authorization entries can authorize another transaction
through their signature expiration ledger.
Send expiry alone therefore proves nothing about their external use.
A classic `SentOutcomeUnknown` attempt needs checked two-endpoint outcome
or non-inclusion evidence, or the explicit operator receipt-clear procedure.
The operation transitions and recovery rules below describe those exits.

For exposed intents, an endpoint-identity or signature-binding read refusal
calls `pre_send_bound` when local identity facts decode, before returning the
read error. Only a successful call leads to the `outcome` callback.
A boundary scope error, binding storage error or fact/plan mismatch returns before
`pre_send_inner` and skips its receipt, row, reservation and approval writes.
After binding records exposure, a repeated scope refusal retains existing charges.
It attempts an unknown operation outcome and approval consumption without another receipt or accounting write.
Inside `pre_send_inner`, a window precheck error skips the pending row and reservation write.
Exposed refusal handling preserves existing records and attempts retention
only at the stages it reaches.

On the authorized path, classic send-by is the envelope's `maxTime` less `PROTECTED_SEND_MARGIN_SECONDS` (30 s), capped by authority expiry and persisted on the attempt (`AttemptRequest.send_by_ms`, unchanged across restart). The resolver and submit entry refuse a deadline inside that margin before their requests, with `network.protected_authorization_refused` and the logged label `deadline_within_margin`. Protected MCP envelope rebuilds refuse with `simulation.deadline_invalid` after their earlier entry, semantic and authority checks, before protocol nonce verification and signing. They preserve the accepted zero-minimum Time bounds and compare the rebuilt envelope exactly; standard rebuilds retain absent preconditions and reject presented Time or V2 bounds by divergence. These library checks apply in both builds without enabling protected-testnet public writes. A margin of 30 s leaves the network time to take a transaction sent at the send-by instant before its time bound closes.

For authorized x402 payments, the library reads `getLatestLedger` before creating the authorization and again after signing. It measures headroom from the highest ledger it has seen, including the unsigned simulation, both readiness checks, the oracle, the fresh reads and any earlier ledger passed through `with_observed_ledger`. With fewer than six ledgers left, the library returns `X402Error::Margin`. With exactly six left before authorization, `send_by_ms == observed_at_ms`, so it returns `X402Error::Deadline` without creating an authorization or reserving funds. Both errors use `network.protected_authorization_refused`. Seven ledgers allow the payment to proceed if the deadline has not passed. Preparation checks the cumulative 30-second budget before and after `resolve_soroban_intent` without cancelling or time-limiting the resolver's interior; on post-return expiry, the minted authorization is immediately guarded and invalidated unconsumed before signing. After the persistence and pre-sign callbacks return, the original preparation deadline and wall-clock `send_by_ms` are rechecked immediately before signing. Signed re-simulation is the first transmission of signed bytes and is bounded by `min(signed_phase_start + submit_timeout, send_by_ms)`, rechecking the unchanged wall-clock `send_by_ms` before the first transmission and before every busy retry (`simulate_transaction_envelope_within`). No ledger read runs after exposure; MCP release checks only the wall clock against the `AuthorizedPayment.send_by_ms` field through one shared helper before child consumption (cleaning up the unconsumed child while retaining exposed obligations) and again at final handoff after child and pending-approval consumption (retaining consumed records).

Across submissions there is no retry: no recovery path sends. `tx status`, `stellar_transaction_status`, the reconciliation pass before each value verb's gate, and `tx receipt clear` read the chain and write the wallet's records, and their tests count zero sends. The idempotent helpers `submit_transaction_idempotent` and `reconcile_receipt` have no caller in the shipped verbs and are not part of the recovery protocol.

The confirmation poll asks `getTransaction` every 2 s under the send deadline. No poll request and no sleep between polls runs past it. An answer that arrives after it is not accepted. The caller gets the timeout outcome and reconciles the hash with `tx status`. The retention-aware poll of the idempotent path makes one exception. At the deadline it runs one final `getHealth` retention check, bounded to 2 s, so it returns within the deadline plus 2 s.

A timeout, poll failure, unexpected status, or uncertain send returns `submission.tx_timeout` with the transaction hash, with or without a submission recorder. With a recorder, each retains the receipt, pending audit row, and potential spending. A reported rejection or on-chain failure alone also retains accounting; no single endpoint supplies definitive failure authority. Checked recovery governs settlement and its accounting disposition. A reported success stores chain time separately from its first local observation. See [persisted exposure accounting](#persisted-exposure-accounting) for retained charges and clear consequences.

A standalone identity check, the one a command or tool runs before its first read, runs under its own deadline. On CLI `pay`, `claim`, sponsored `accounts create`, and `trustline`, the identity check and each readiness check (including mainnet's post-consent pre-mint readiness check) get a fresh `PRE_SEND_BUDGET` (30 s) from their start. Their authorization resolver probes also get fresh budgets (and `FloorSource::read` inside the resolver starts its own fresh 30 s deadline). A standalone command or tool probe timeout returns `network.endpoint_identity_unavailable`; an authorization resolver probe timeout returns `network.protected_authorization_refused`. Before authorization resolution, a readiness check or account read that exceeds its readiness deadline returns `network.endpoint_not_ready`. The authorization resolver maps failed floor readiness or account reads to `network.protected_authorization_refused`.

Without `mainnet-write`, the four classic MCP prepares, their commits, and both x402 payment tools refuse a mainnet profile at entry, before any endpoint request. Otherwise, each classic MCP prepare shares one 30-second deadline between its probe, readiness check, and source-account reads with sequence catch-up. Payment starts it at call entry; create-account, claim, and trustline start it just before the probe. Payment's destination and memo reads, claim's balance-entry and separate trustline reads, and every prepare's fee selection are outside that deadline. The issuer and requested source trustline share the source-account deadline. Each classic commit runs its entry identity probe before operation lookup under a fixed 30-second budget; after operation lookup, entry operational readiness and the source-account read with sequence catch-up (including `stellar_trustline_commit`'s issuer and requested trustline) share that same 30-second entry deadline on both supplied-envelope and canonical routes, while other ancillary reads are outside it. Mainnet classic commits also enforce a fresh readiness check immediately before signing, followed by post-mint oracle observation bounded to `min(2 s, remaining_authority / 2)`. Testnet classic commits run neither, so their last readiness check is the entry check after operation lookup. Both x402 tools thread one lazily started early 30-second readiness deadline through W-payee eligibility, payer preparation, and execution entry. On mainnet, a matching `balance_floor` rule for a payee other than W runs payer preparation first, so the payment's first request is `getHealth`, not `getNetwork`. Library preparation (identity, readiness, unsigned simulation, witness, later readiness, and pre-mint headroom read) ends at the earlier of 30 seconds after its start and the deadline the tool passes, independent of `submit_timeout_seconds`; mainnet `stellar_x402_create_payment` passes the shared early deadline. On testnet and mainnet, a matched classic balance-floor rule gets its own deadline for readiness and its observed operating-account read. There is no single timer for all work before signing, and ancillary reads are not all timed.

Inside submission, identity and signer-set reads share a fresh 30-second pre-send budget. Exhaustion returns `network.pre_send_timeout` before transaction submission. On authorized submission, an earlier signed send-by deadline ends that budget first with `network.protected_authorization_refused`. `pool init` keeps `--timeout-seconds` for its check. On the four classic actions, `--timeout-seconds` and the profile's `submit_timeout_seconds` bound only send and confirmation; on x402, `submit_timeout_seconds` bounds signed re-simulation alongside the fixed `send_by_ms`; the CLI flag falls back to the profile setting, then 60 s.

The wallet has no automatic failover: the secondary and oracle endpoints verify reads and never send a transaction. It has no circuit breaker either, because the CLI runs one command per process.

Authorized submission on Mainnet and protected Testnet shares one negative-answer verifier.
A primary `FAILED` counts as failed on chain only when the oracle at the authorization's signed oracle host confirms it.
The mint copies that host from the verified enablement, with the checked profile's chain, into the authorization; no stored format carries it.
The supplied oracle client must normalize to that host, nondefault port included, and pass the profile's provider host and operator rules.
Otherwise the submission sends no oracle request, records `TransportAfterSend` and returns `submission.tx_timeout`.
An admitted oracle must report the grant's chain under the protected protocol rule.
The oracle identity probe retries within the remaining send deadline; after identity succeeds, one `getTransaction` reads the local hash on the same client.
No request starts at or after the send deadline, and an answer at or after it does not count.
The answer counts only when it is `FAILED`, names the requested hash as parsed bytes, and carries a decodable failure result.
The oracle's own result code is returned and reported as `OnChainFailed`.
Every other answer, and every authorized send refusal, stays `TransportAfterSend` with `submission.tx_timeout`.
The oracle never sends, and no negative report releases the receipt, the pending row, the reservation or the sequence.
Ordinary submission keeps the primary's own `FAILED` and refusal mapping.

### Which accounts answer for which signatures

For a `Tx` envelope: the transaction's own source account and every distinct operation-level source account, because an operation-level source contributes its own authority and is signed for separately. For a `TxFeeBump` envelope: the fee source answers for the outer signatures and the inner transaction's sources for the inner ones. Muxed accounts resolve to the underlying G-account, which is where the signer set lives. The distinct set is fetched in a single `getLedgerEntries` call; an account absent from the ledger is `network.account_not_found`, refused before anything is sent.

One class of operation source is absent from the ledger by construction: an account that an earlier operation of the same transaction creates. It exists when the operation applies but not when the envelope is submitted, and its signer set at that point is exactly its own master key, which is the account id. Such an account is therefore not requested from the ledger and its candidate key is derived locally. The CAP-33 sponsored-creation sandwich is built this way, with the new account signing the `EndSponsoringFutureReserves` operation that names it as source. The derived key's signature must verify under the endpoint's network id.

### Per-signature verdict

Each `DecoratedSignature` carries a four-byte hint, the trailing four bytes of the signer's public key. The hint narrows the gathered signers to those whose key bytes `28..32` match it; the signature must then verify against one of those candidates under the payload rebuilt for the endpoint's network id.

- verifies under the endpoint's network id: accepted
- fails under the endpoint network but verifies under mainnet: `network.envelope_signed_for_mainnet`
- verifies under neither: `network.envelope_signature_unverifiable`
- a signature set carries no decorated signatures at all: `network.envelope_unsigned`, refused before the round trip. The sets are checked separately, so a fee-bump with a signed outer and an unsigned inner is refused here rather than on chain

Every signature must pass, and each signature set must have at least one. Hash-x and pre-auth-tx signers contribute no ed25519 key, so a signature only such a signer could account for has no candidate to match against and is refused rather than waved through. The posture is closed by construction: an envelope carrying a signature this layer cannot account for is not submitted.

## Policy V1 evaluator

`PolicyEngineV1` (`crates/stellar-agent-core/src/policy/v1/mod.rs`) is the signature-verified typed-criteria engine, active when the profile's `[policy]` table sets `engine = "v1"` (the default for a new profile). The alternative, `NoopPolicyEngine` (`policy/mod.rs`), is selected by `engine = "noop"`. It supplies one policy boundary alongside entry, signing, and submit checks. A standard testnet profile allows all tools. A protected profile allows tools with `destructive_hint = false`. A destructive tool on a protected profile returns `Err(PolicyError::NotImplemented)`, surfaced as `policy.engine_required`.

An enrolled owner authorizes the engine selection through the signed V2
policy's optional top-level `engine`. It accepts `v1` or `noop`; omission means
`v1`. V1 rejects the field. Canonical bytes place it after `sequence`.
CLI, MCP and the shared builder verify signature, scope, sequence and owner
continuity before returning either engine. A profile mismatch refuses with
`policy.engine_selection_unsigned` before pin advancement. Authorized Noop
returns no runtime proofs and grants no mainnet write authority.
Only genuine absent enrollment retains ownerless behavior; unreadable state refuses.

### First-match default-deny

`PolicyEngineV1` wraps one `PolicyDocument` whose owner ed25519 signature is verified at load. `evaluate` resolves the rules whose `ScopeId` matches `(profile_name, project_id)`, then walks them in declaration order. The first rule whose `RuleMatch` (tool name + chain-id filter) matches is selected. Its criteria run in order through `Criterion::evaluate_decision`. The first denial returns `Decision::Deny`. An escalation requires approval only if no criterion denies. If every criterion passes, the rule's `decision` is returned. If no rule matches, the engine returns `Decision::Deny(DenyReason::NoMatchingRule)`, default-deny.

### Criteria catalog

Each criterion is a `Box<dyn Criterion>` (`Send + Sync`) with a snake_case kind tag. The catalog (`policy/v1/criteria/mod.rs`):

| Kind tag | Purpose |
|----------|---------|
| `asset_allowlist` | Pinned `native`, classic `CODE:G...`, or contract `C...` identities; other valued legs refuse with `policy.deny.asset_not_allowlisted` |
| `per_tx_cap` | Per-transaction value cap |
| `approval_above` | Per-transaction approval threshold on `allow` rules |
| `per_period_cap` | Sliding-window per-period value cap |
| `rate_limit` | Sliding-window count of recorded calls, one shared count per profile and window |
| `counterparty_allowlist` | Destination allowlist (`G_ACCOUNT` for G/M, `C_ACCOUNT` for C/W, `KNOWN_ISSUER`, `HOME_DOMAIN`); a base G or C covers its muxed destinations, and an M or W entry covers only itself. `SEP10_IDENTITY` and `ONE_TIME_ADDRESS` are reserved. `KNOWN_ISSUER` checks debit legs unless `gate_inflows = true`. The v2 `unlisted` table denies, escalates, or budgets a verified recipient outside the list. |
| `minimum_reserve` | Minimum-reserve guard (classic-account tools only, see below) |
| `inner_invocation_count_cap` | Multicall inner-count cap |
| `bundle_aggregate_cap` | Multicall aggregate-value cap (implicitly enforces the Generic-rejection check below, on any rule that carries it) |
| `restrict_bundle_to_recognised_kinds` | Reject generic / unrecognized inner kinds |
| `bundle_per_period_cap` | Per-period cap across a bundle (implicitly enforces the Generic-rejection check above, on any rule that carries it) |
| `bundle_per_tx_cap` | Per-tx cap applied to each inner (implicitly enforces the Generic-rejection check above, on any rule that carries it) |
| `bundle_rate_limit` | Rate limit across a bundle |
| `quorum_satisfied` | Refuses in shipped CLI and MCP dispatch paths because no quorum view is supplied |
| `home_domain_resolved` | Counterparty `stellar.toml` resolved/cached (contract counterparties only, see below) |
| `sep10_session_active` | Refuses in shipped CLI and MCP dispatch paths because no SEP-10 session view is supplied; `profile sign-policy`, signed `profile policy add-counterparty`, `profile enable-protections`, `profile policy-check` without `--origin`, and `approve credential enroll --origin-from` refuse a body that holds it |
| `sep45_session_active` | Refuses in shipped CLI and MCP dispatch paths because no SEP-45 session view is supplied; `profile sign-policy`, signed `profile policy add-counterparty`, `profile enable-protections`, `profile policy-check` without `--origin`, and `approve credential enroll --origin-from` refuse a body that holds it |
| `total_budget` | Non-renewing allocation of one asset per signed policy, on v2 `allow` rules; its epoch is the policy digest |
| `balance_floor` | Absolute native floor over an observed account read, v2 only |
| `memo_binding` | Required memo per bound `G...` destination, v2 only |

Classic policy effects retain the envelope's exact memo kind and value. The
internal argument map keeps `memo` as text or null and adds `memo_kind` for all
five kinds. ID, hash and return payloads use `memo_id` as a canonical decimal
string, or `memo_hash` and `memo_return` as lowercase hex. A known no-memo
transaction carries `memo_kind = "none"`; absent, malformed or contradictory
facts produce no memo fact. A known no-memo fact and an absent fact both fail a
destination's memo binding. Path
payments retain the full destination and memo while sizing the send-side debit.
Preparation uses the parsed memo; commit derives facts from the envelope before
policy evaluation and retains the existing envelope integrity checks.

W addresses decode for inspection and display. Envelope signing, submission,
plain SEP-43 auth signing, multicall arguments and CLI execute arguments refuse W
before signing, sending or persistence. Staged pay and claim refuse W before
keyring access, policy evaluation and audit preparation. These paths identify
the unsupported W address form. The MCP SEP-43 transaction and auth-entry tools
answer `sep43.invalid_xdr`. Network-layer envelope signing and submission answer
`protocol.xdr_codec_failed`.
The MCP SEP-43 transaction tools and the staged `--sign-only` of pay and claim
refuse an envelope with 20 signatures at the same place and with the same codes.
`--submit-only` accepts it, because it adds no signature.
x402 payee signing admits W only under an admission from an endpoint identity
at protocol 30 or later; plain SEP-43 signing, envelope signing and submission
keep refusing W.

Recipient classes govern the `unlisted` table. Each debit leg is `Listed`,
`Unlisted` (well-formed, verified, outside the criterion's own list), or
`Unverifiable` (missing destination or asset, an unverified home-domain step,
or an unsupported kind). The strictest class over the legs and kinds governs.
Only `Unlisted` reaches the mode; every other failure keeps the criterion's
first denial in kind order. G_ACCOUNT and C_ACCOUNT form one address check,
at their first position. A listed destination needs its kind and an exact
entry or base G or C. An exact M or W entry covers only that mux id.
Other forms and malformed strings return a fixed evaluation error.
Inflow legs carry no class. Reserved kinds are unverifiable without debits too.
HOME_DOMAIN can deny an inflow-only call while its class remains Listed.
Raw arguments keep denials in every mode. Exempted opaque signing and generic
bundle inners refuse because third-party transactions have no evaluated effects.
No recipient class or amount exists for a budget or approval threshold to bind.
The evaluation carries the class of the matched rule on its
`ValueEffects`, and budget sizing reads it there instead of classifying again.
A budget entry uses the key `unlisted:` plus the asset's `total_budget_identity`
on the profile's network at the window's length, shared by every rule, so a
classic asset and its asset contract share one counter. A bundle accumulates
unlisted transfers in its overlay. The window, the overlay, and the attempt sum
with checked arithmetic, and an overflow refuses with
`policy.accounting_overflow`.
Beyond either budget bound, effective protected requirements escalate;
standard requirements deny with `policy.deny.unlisted_budget_exceeded`.
Each contributing debit must be nonnegative before evaluation or sizing sums it.
The durable window maps a stored `unlisted:` bucket to the same identity when it
compares, hydrates, and admits, so rows an earlier build wrote count in the
same counter and keep their stored bytes. Unlisted sums there are checked: an
overflow returns `AccountingOverflow` and a negative stored amount returns
`AccountingInvalid`, before any write. Each surface maps these errors to its own wire codes.
Hydration keeps a negative row as stored, and evaluation refuses its bucket with `policy.accounting_invalid`.
The unlisted key contains no policy digest. Re-signing preserves its rolling
usage, and reopening the store hydrates the same counter.
`mint_into` derives the admission mode from the mint's own verified authority,
after the nonce check and consumption or the parent check. Under an approval
authority an unlisted hold passes the spent allowance and still counts in
full; every other limit applies. Under a policy authority a spent allowance
refuses with `policy.approval_required` and nothing is written. The recorders
outside the mint keep the restrictive admission and refuse with the policy
denial.
The loader admits at most one table per rule and requires every table of a
policy to equal the first as parsed: mode, asset after its `native` default,
both bounds, and window. Equal budget tables share one counter per asset
across the rules that carry them. A rule without a table, its allow list, and
its caps are unaffected. `validate_unlisted` checks each table against the hard caps of its
own rule.

On testnet, the toolset outer gate evaluates payment effects provisionally.
Sign-payment uses the decoded envelope.
stellar_pay uses the routed arguments and the payment parser's resolved amount.
The provisional outer gate defers `minimum_reserve` and `balance_floor`, in its own snapshot and instant.
It reads the spending window and records nothing.
The routed preparation and envelope commit then evaluate the same profile-bound outer rule strictly in the routed snapshot and instant, over the authoritative payment facts, the same raw names, the selected source view and the routed identity view.
`toolset_governing_outcome` composes that strict outcome with the routed outcome first, so a strict denial refuses with its own code before the carried interval is checked.
The carried provisional outcome then composes as a constraint: its approval requirement and absolute end still apply, and a fresh approval request wins a tie with it.
The routed commit enforces approval and records once after confirmation.
The early outer gate has no identity view, so a HOME_DOMAIN criterion it evaluates remains unverifiable.
On mainnet, `stellar_toolset_invoke` admits only its exact `stellar_pay` and `stellar_pay_commit` actions, through mainnet write admission; every other toolset action refuses.
These actions skip the provisional outer gate.
Their routed handler evaluates the outer `stellar_toolset_invoke` rule in its own policy snapshot with its account view.
A floor on either selected rule supplies one observed source view to both evaluations.
The resolver binds both first matching rules to that observation and enforces their greatest minimum under the mint lock.
It composes that decision with the routed decision.
`stellar_rule_create` and all non-payment signing actions on mainnet refuse with `network.mainnet_write_forbidden` before the outer gate.
Every other mainnet toolset action meets the outer gate first and then refuses with the gate's code or `network.mainnet_write_forbidden`.

`total_budget` entries carry the policy digest as their epoch, use the key
`total:<asset>` with a zero window, and count regardless of age. The window
file stores the epoch on every newly admitted total hold and row.
`PolicyEngineV1::new_verified` sets the digest from the signed canonical bytes,
and `VerifiedPolicy::digest()` returns the same value. An engine built outside
the verified loader has an all-zero digest, under which any `total_budget`
evaluation, sizing, or recording call fails with `CriterionEvaluationFailed`.

`approval_above` shares `per_tx_cap` amount extraction and fail-closed value
checks. Its `asset` and positive `max_stroops` threshold apply only to `allow`
rules. The loader requires the threshold below every `per_tx_cap` on the same asset
in that rule.
An amount above the threshold produces `RequireApproval` with the criterion
name and threshold in `ApprovalRequest.reason`, using the default approval TTL.
A failing criterion denies regardless of criterion order or escalation.

The bundle gate decomposes the encoded declared calls. Only a typed transfer from the wallet has a sized value effect. Every other call is opaque to matched per-call value criteria.

Multicall bundles also carry a hard floor independent of policy: `evaluate_bundle` denies any bundle with more than 50 inners (`DEFAULT_INNER_INVOCATION_COUNT_CAP`) before rule resolution. Policy authors may configure a lower cap but cannot raise it above the floor.

The allowlist, single-call caps, bundle caps, and period accounting share
network-aware asset identity. A classic asset and its SAC count together;
a SAC derived on another network does not match the classic identity.
Claim legs have no asset and are not covered by the allowlist.

Version 2 policies accept the signed protections table under `[protections]` or
`[mainnet]`, refusing a file that carries both. Both spellings canonicalize
under `[mainnet]` with optional `chain` first, so identical content shares one
digest and signature. A mainnet profile accepts an absent `chain` or
`chain = "stellar:mainnet"`, a protected testnet profile requires the table
with `chain = "stellar:testnet"`, and a standard testnet profile refuses the
table under either name.

The signed optional `approval_origin` and
`approval_cert_spki_sha256` fields follow the credentials in canonical
scalar order. Omitted fields emit no bytes; policy version remains 2.
The document digest covers both fields, so the policy fact digest needs no
additional markers or fields.

The common body parser and verified projection share origin and pin grammar
validation in every build. Closed-key checks precede signature verification;
signature verification precedes semantic validation and pin advancement.
The minimum and unsigned bootstrap extraction share the pairing check.
Bootstrap extraction checks the closed mainnet key set without requiring
credentials or a signature. Profile settings cannot supply or override these
signed values. Protected presence reads them: both fields select the
relying-party ID, the exact origin, and the certificate pin that a ceremony
binds, and their absence selects `localhost`.

Every build requires `approval_credentials` with 1 to 16 credentials
in any policy with a `[protections]` or `[mainnet]` table; the loader, the minimum evaluator, the
profile-body validator, and the canonicalizer share one parser, and the
canonical form sorts the entries by raw credential ID.
Both builds enforce the minimum policy when a protected profile loads or
signs a v2 body with `[protections]` or `[mainnet]`. It requires a positive
sequence, a profile-specific scope, at least one rule, exact actual-chain and
tool matches, and no opaque signing or home-domain criteria.
Approval rules require an explicit TTL of at most 86,400 seconds.

Selected protected profiles with a verified table verify installation bindings
in both builds. Stored, supplied and verified protection requirements must agree.
The verifier validates stored protection/version identity and consumed oracle records
before nonce access. It checks no secondary RPC configuration and grants no signing capability.
The MCP server builds a checked write context and verifies the enrolled signer
for enabled protected testnet profiles in both builds. It does the same for
enabled mainnet profiles when the build includes `mainnet-write`.
Protected testnet V1 initialization authors an actual-chain unsigned draft.
Enrollment and installation enablement work in both builds.

Non-deny value-out rules require one asset allowlist, a destination allowlist
with `G_ACCOUNT` or `C_ACCOUNT`, per-transaction and per-period caps covering
every allowed asset, and a rate limit. Non-deny trustline and claim rules,
commit tools included, also require a rate limit. Trustline rules require one
asset allowlist; claim rules must not carry one. Read-only rules need no value
caps.
Allow `stellar_balances` and `stellar_transaction_status` so MCP can reconcile
a timed-out submission. Message-signing tools are outside the read-only set.

The signed mainnet table requires a classic per-operation fee cap. Optional
cross-check thresholds are positive i128 values with pinned keys; the native
threshold respects `MINIMUM_FLOOR`. Native SAC aliases and duplicate classic/SAC
keys refuse. The optional authorization TTL is 1 to 120 seconds.
`ThresholdSet::from_profile_and_signed`, `select_signed_classic_fee_cap`, and `check_classic_fee_cap_signed`
combine a signed value with the profile's: the effective threshold and fee cap
are the per-asset minimum, and a profile value above a signed one emits a
warning; without a signed value nothing warns. On protected profiles,
`select_signed_classic_fee_cap` requires the signed classic cap even when a
profile cap exists. `ThresholdSet::threshold_for_requirements` and
`cross_check_requirement_for_requirements` enforce the upper bound and refusal
rules on protected profiles: each threshold never exceeds the signed threshold,
else `MINIMUM_FLOOR` for XLM and its actual-chain SAC, else none, which refuses.
`ThresholdSet::threshold_for` and `cross_check_requirement` delegate with default
protections for `chain`. A profile value above that bound, or for a token
without a signed value, is not applied and logs nothing. An unsigned profile
edit therefore cannot remove the witness requirement. Admitted classic callers
use effective signed/profile values, and the resolver independently
reevaluates them. See the normative
[policy schema](../profiles.md#mainnet-policy-body),
[minimum](../profiles.md#enabled-policy-minimum), and
[fee and threshold rules](../profiles.md#thresholds-and-fees).

`stellar_pay` and `pay` refuse a payment without a memo to an account whose
`config.memo_required` data entry is `1` (SEP-29). For a destination that needs
a memo without that entry, such as an exchange deposit account, a version 2
policy binds the destination with `memo_binding`. A payment to a bound
destination without the bound memo refuses with
`policy.deny.memo_binding_mismatch`. [Concepts](../concepts.md#v1-engine)
states the binding rules.

### Persisted window-state store

Stateful spending criteria read amounts and counts from `PolicyStateStore`. Confirmed spend uses ordinary timestamps. Submission exposure has a separate execution bound, first success observation, reported chain time, admitted duration, and accounting horizon. Both persistence and hydration count exposure at equality and expire it strictly after its horizon.

`rate_limit` and `bundle_rate_limit` key their entries by profile name, the fixed scope specificity `1`, the bucket `rate_limit`, and the window. Neither the rule nor the tool is part of the key. Every rate-limit criterion of a profile with the same window reads one shared count. Each criterion compares that count against its own `max_calls`. An entry is written only at these points. `record_pending` reserves a submission immediately before its send. `record_authorized` records an x402 or MPP authorization, a SEP-43 signing, a message signature, a SEP-24 session, or a Friendbot request before it starts. `admit_signed_intent` admits a smart-account signing before its first signature. The authorization ledger turns the hold of a protected authorization into an entry when it is consumed, or when its claim expires. The CLI and MCP dispatch gates evaluate without recording. Endpoint failure and refusal retain the count. Exposure keeps its admitted duration across policy edits.

`PersistedWindowStore` is one file per profile at `<canonical_data_root>/policy/<profile>.window`. It lives in `stellar-agent-network::policy_state`, not `stellar-agent-core`; see the crate-placement rationale in that module's rustdoc. The store needs the keyring primitives that live in `stellar-agent-network`, and `stellar-agent-core` must not depend on `stellar-agent-network`.

- Format: `[32-byte HMAC-SHA256 tag] || [canonical JSON body]`, an embedded-tag layout mirroring the counterparty `stellar.toml` cache's v2 format. `i128` amounts serialize as decimal strings, never a bare JSON number.
- Versions: The `WIRE_VERSION_*` constants in [store.rs](../../crates/stellar-agent-network/src/policy_state/store.rs) own format numbers and the reader ceiling.
  Current and prepared snapshots must satisfy their format invariants and carry complete authenticated network scope.
  Older unscoped formats decode for integrity checks but refuse use with `policy.window_chain_unverifiable`.
  A format above the reader ceiling refuses with `UnsupportedVersion`; use a build that understands it.
  `select_wire_version` selects field requirements and preserves committed floors after fields disappear.
  Absent lineage and legacy mainnet operation provenance retain their serialized form.
  Duplicate record fields and unknown intent fields refuse the authenticated file.
- Authorization ledger: [Authorization records and recovery](#authorization-records-and-recovery) owns admission, hydration, expiry, consumption and retained obligations.
- Key: the profile's `policy_window_state_key_id` keyring coordinate (`stellar-agent-policy-window-<profile>` by convention), lazily minted on first write.
- Lock: `WindowStoreLock`, an OFD-advisory exclusive lock on a file in the policy-state directory named by the window-state keyring entry, serializes every read-modify-write (record, reset, resign, authorization transitions) across processes; every store handle and every pin operation over one entry takes the same lock, whatever store path it names. It lives in `stellar-agent-core::policy::state_lock`, and the policy pin at `(<window service>, <window account>-policy-pin)` is read and compared under it. The verified policy advance writes the pin under the same lock. Without `test-helpers`, no public function writes a pin the caller composes.
- Admission: `record_pending` (the write that reserves a submission's spend, immediately before the send) re-applies the governing criterion's comparison under the lock it already holds, against the file it has just read and verified. Each entry carries the limit that governs its bucket (`WindowLimit::Amount { asset, window, max_stroops }` or `WindowLimit::Count { window, max_calls }`), derived from the same fields the criterion's `evaluate` compares against and never persisted. A batch any bucket can no longer admit is refused as `WindowStoreError::PolicyDenied`, carrying the `DenyReason` the criterion produces for that condition, and nothing is written; entries of one batch on one key accumulate against each other. A same-key pending record dated more than 30 seconds past the entry's own clock fails the gate's query closed, and admission refuses it as `policy.deny.evaluation_error`; the diagnostic names the host-clock offset. Confirmed ledger close times count toward the cap even when they are ahead of the host clock. The recorder maps that refusal to `WalletError::PolicyDenied`, reporting the gate's `policy.deny.*` code at every surface. Unexposed cleanup unwinds the receipt, pending row and held sequence. An exposed intent retains existing records and attempts approval consumption. The gate reads the window before the transaction is built and signed, so without this recheck two callers on one profile could each pass the gate against the same state and both spend against it. A total entry is admitted only under the pinned, unretired policy, and only when its limit and key agree. Rows and holds of its bucket and epoch count at any age. Every spelling of one asset, as any build stored it, counts in one bucket.
- Atomic write: temp file + `sync_data` + rename + parent-directory fsync, the same discipline as the audit log's rotation `write_sidecar_atomic`.
- Retention: ordinary confirmed history has a one-week retention ceiling (`1w` = 604,800 seconds).
  [Store retention](../../crates/stellar-agent-network/src/policy_state/mod.rs) identifies pruning transitions; re-signing preserves body bytes.
  Exposure follows [accounting horizons](../concepts.md#accounting-horizons).
  Accounting-expiry records survive until audit acknowledgement and receipt projection both complete, then until their observation exceeds retention.
  A counted total row never leaves the allocation by age.
  Final total rows follow the [folding boundary](../concepts.md#v1-engine) for their scope, canonical asset and policy digest.
  The same commit removes the row and preserves its full amount in the sum.
  A final row awaiting its decision's receipt projection stays individual.
  A counted authorization total row with a retained checked success is final, whatever its status.
  Other pending, exposed or unresolved claimed rows stay individual; negative legacy rows never fold.
  Sums retain each digest's usage through reset and carry no row count.
  Overflow refuses with `Invalid` and `a total-budget sum overflows`; submission recording and accounting-expiry delivery can append their audit rows before folding detects it.
  Released total rows age out after retention once their decision's receipt projection completes.
  Operation capacity is measured after pruning; read-only status prunes its copy without folding.
- Failure posture: a tampered (HMAC mismatch) or unparseable store file is fail closed. No verb recovers a tampered or unparseable store; create a profile under a new name. A persistence failure can leave a prepared image; readers accept only an image matching the committed counter. Precommit refusals preserve the committed state. `PolicyEngineV1`'s construction site hydrates the store BEFORE the engine is usable. A hydration failure refuses engine construction (`policy.engine_unavailable` / `BuildRegistryError::PolicyEngineError`) rather than silently starting with an empty store. On every chain, an authenticated file of a newer format version refuses reads with `UnsupportedVersion` and the reset with `profile.reset_window_state_newer_version`; use the build that wrote it. Loading pre-release state below version 12 retires its pinned digest for totals without reconstructing debits. A file from version 12 through 14 moves to version 15 without retirement or a new signature once it holds a final charge or a sum. Its confirmed total rows become final only when their origin is proved. A policy with a different signed digest starts at zero.
- Protected integrity: mainnet and protected testnet profiles report the six
  window-state integrity defects with `policy.window_state_unverifiable` in
  either build. These defects are a missing committed file, missing key,
  unusable key, malformed file, HMAC mismatch, and generation mismatch.
  No failed verification replaces a key, file, or committed generation.
  An absent file with no committed generation is a genuine first run.
  No verb recovers an unverifiable store; create a profile under a new name.
  Standard testnet profiles keep generic integrity errors, including after
  protections are disabled. They also refuse every defect without changing state.
- Reset authority: effective open or claimed authorizations block reset on both
  networks in either build, including after protections are disabled.
  The refusal is `profile.reset_window_state_open_authorizations`.
  Authority counts from mint time inclusive to expiry exclusive on the store clock.
  Reset checks integrity, owed expiry audit, live signed intents, open authority,
  operations, and approvals before consent and the reset audit row.
  Nonterminal operations refuse with `reset.operations_open`; pending approvals
  inside their waiting windows refuse with `reset.approvals_pending`.
  [Authorization lifecycle](#authorization-records-and-recovery) defines expiry and reset survivors.
  These inspection and reset checks grant no signing capability.
- Rotation: `stellar-agent profile rotate-policy-state-key <name>` first verifies an existing store file's tag under the old key. It refuses the rotation, changing nothing, when the tag does not verify or the file exists without a minted old key. It then writes a fresh key and replaces the tag over the store file's unchanged body. `PersistedWindowStore::rotate_key` runs the checks and both writes under one hold of the window lock. After a failed file write it reads the file again and puts the old key back only if the file does not carry the new tag. A file that cannot be read may carry it, so the new key stays. After a failed key write it puts the old key back. A process that dies between the key write and the rename leaves the new key beside the old tag. No command recovers from that; a backup of the old key entry does. The new tag has the same "recompute the tag over the unchanged body" shape as `rotate-audit-key`'s chain-root sidecar re-sign, so accumulated history survives rotation.

`PersistedWindowStore::total_usage` reports the committed use of one digest per scope and canonical bucket. It holds the existing shared window lock across the pin read and the authenticated state read. It requires the pin to name the requested digest. It reads every persisted hold, row, settled sum, and retained intent leg as admission counts them, and it sweeps, prunes, retires, and writes nothing. An absent store under that pin has no use. A missing pin or lock file, another pinned digest, history below version 12, a retired digest, a negative row, or an overflow reports no use with a typed reason. `profile enable-mainnet --check` reads the state without hydration and reports use only when the verified body's digest equals the inspected and the locked pin.

Diagnostic and floor native reads share checked accumulation and release evidence.
Native aggregate overflow returns `AccountingOverflow`.
Diagnostic and floor errors surface `policy.accounting_overflow`.
The diagnostic sum retains exact i128 values above u64::MAX; the floor refuses values outside u64.
Failed chain accounting checks close-time conversion before dispatch, even when no exposure rows match.
An arithmetic refusal publishes no accounting successor or exposure audit row.

A total debit leaves its sum in four ways. An unclaimed hold is invalidated, or a committed sweep expires it. A checked failure or non-inclusion of its own attempt releases it once. The writer that reserved it cancels it before the signed bytes leave the process. Every other transition keeps it counted, including operator clears, accounting expiry, and other cancellations. A fee that a failed transaction paid stays charged.

Successor commits that establish native coverage select at least `WIRE_VERSION_NATIVE_COVERAGE` through `select_wire_version`.
Re-signing preserves the body and format. The Versions bullet above owns compatibility and serialization rules.

A total row is final when no supported release can change it. Admitted authorized spend and a consumption without a transaction are final. So is a counted row of an authorization whose retained attempt holds a checked success, whatever status it reached. A success decided while its claim still holds keeps the hold charged; the conversion of the hold marks the row final while the decision is retained. Final means no later release applies, not that an external authorization executed.

The migration retirement threshold stays at version 12. A snapshot below version 15 promotes its proven legacy total rows in the first commit of its successor.

Smart-account signing admits its intent before the first signature. Admission rereads the protected generation under the window lock and counts every live intent against the caps.

Admission takes a checked sizing from the policy engine. The sizing names measured value, no value, an unvalued call that passes every value rule, or no applicable limit. Empty entries process existing closure and pruning without admitting a new charge.

An engine without checked sizing refuses every signing admission. An unvalued call under a value rule without `allow_opaque_signing` refuses with `policy.deny.unsizable_value_effect` before any signature.

One authority keeps one intent identifier whatever its sizing. Admitting it again with other legs refuses with `submission.intent_binding_mismatch`, and the original charge stays.

A refused admission signs and sends nothing. An in-process refusal before the first signer call cancels the admission. From that call on the charge stays, the failed call included.

A bounded invocation charge closes when a later policy check or admission witnesses both profile endpoints above every authorization and envelope bound.

Envelope cancellation, unwinding, reconciliation, accounting expiry, and operator clears leave an exposed charge unchanged.
Witnessed closure and retention end windowed accounting; total-budget charges remain in their original epochs.

Only the endpoints stored in the profile authorize charge closure. Endpoint overrides can bound signatures but cannot close charges.

Environment variables and programmatic overlays do not change which endpoints authorize charge closure.

A refused admission still commits the closures its witness establishes.

Each queried window counts a closed charge through the later of its observation plus that window and its admitted accounting horizon.

A closed intent record remains until more than one week has passed since its observation.

Collection adds its total legs to checked settled sums before removing the source intent in the same successor.
Each sum keeps the maximum existing timestamp and authenticated closure time, with duplicate legs counted separately.
Overflow refuses before any audit append or durable mutation.
Reset collects on its working successor before capturing total rows and sums.
Linked receipt rows never enter total projections, final promotion, or folding; their ordinary lifecycle remains intact.
Admission and binding compare total epochs with the pin under the exclusive window lock, including replay.
The retirement threshold remains 12. Upgrading versions 12 through 15 creates no additional retirement marker.
Stale policy evaluation requires reloading the pinned policy; retired history requires different signed authority through `profile sign-policy`.
Checked recovery on CLI and MCP dispatch and status settles classic attempts only. No CLI or MCP path, including `tx status`, releases exposed signed intents' totals of unknown outcome without proof of non-use.

A schedule charge closes when both endpoints, above every authorization expiration, report its operation done or unset.

Intents without an authenticated purpose remain open. Calls whose authorization tree names `approve`, `increase_allowance` or `approve_for_all` retain their charges without closure by authorization expiry.

Timelock envelopes carry an exact maximum ledger before signing. The maximum ledger is exclusive.

Signed intents and intent links require at least `WIRE_VERSION_INTENT` in [store.rs](../../crates/stellar-agent-network/src/policy_state/store.rs).
Records missing required intent fields refuse as unreadable.
The Versions bullet above covers reader compatibility for current and prepared snapshots.

An unavailable observation leaves retained charges unchanged while the policy check continues. Read-only tools and preparation requests do not acquire charge closure witnesses. The preparation of an MPP charge does, before its policy check.

Reset refuses while an intent remains open or retained. A closed and pruned intent does not block reset.

An open intent without an authenticated purpose permanently blocks reset for this profile. Continue with a new profile.

When an intent is open and the profile stores no `secondary_rpc_url`, the intent view reports that retained intents cannot close and asks for one.

When an intent is open and the stored endpoint configuration cannot load, the intent view reports that only stored endpoints that load close retained intents.

Stateful criteria derive window entries from the same `ValueEffects` used by evaluation and audit. Submission identity, chain scope, and the signed execution bound live in authenticated window state. Duplicate reservations refuse under the store lock.

<a id="persisted-exposure-accounting"></a>

See [accounting horizons](../concepts.md#accounting-horizons) for timed exposure and signed-intent counting.
Unlinked untimed exposure has no accounting horizon, and checked recovery cannot prove its non-inclusion.
Its window entries stay counted until checked inclusion or an operator clear with `tx receipt clear --acknowledge --acknowledge-unbounded`.
After checked inclusion, confirmed debit or fee records age out of their recorded windows.
An operator clear preserves total-budget usage and the counting rules for signed-intent legs.
Repeated reports preserve the first local success observation; endpoint timestamps remain reports.

Checked accounting decisions bind the chain, reservation, generation, and evidence. Proven pre-exposure cancellation, conservative expiry, and explicit operator override have separate transitions. Raw deletion is private. Accounting expiry commits its debit transition and owed event together. Receipt projection follows the commit.

The signing gate permits only the subject, signer and payload of each signing the admitted plan names. Another credential, digest, signer or envelope refuses with `submission.intent_binding_mismatch` before its signer runs.

Final submission binds the envelope to its admitted intent. The recorder recomputes chain, invocation, envelope source and sequence, authorization subjects, nonces, expirations, rule identifiers, signer descriptors and legs, and refuses any difference.

The bound envelope's reservation records carry the intent identifier and count nothing themselves. A repeated bind changes nothing, and a resend of the same bytes refuses as `submission.tx_already_submitted`.

Delivery holds the writer guard, verifies retained history, and appends only when the decision identifier is absent. A second authenticated commit acknowledges delivery.

Restart before append replays the obligation. Restart after append finds a retained identifier and acknowledges it without duplication. Restart after acknowledgement retries incomplete receipt projection. Operator clears write their acknowledgement row before changing capacity.

MPP and standard testnet x402 authorizers use `record_authorized_window_state`, which applies the reservation comparison under the file lock before signing or signed RPC re-simulation. Refusal records no entries, withholds the credential, and carries the governing policy denial to the caller. Admitted authorization spend consumes window headroom even if subsequent signing or delivery fails. Its total-budget rows are final charges, which fold after retention without lowering the charge. A later remote failure is not proof that an issued authorization went unused. The x402 tools validate the payment requirements in full before the dispatch gate, so invalid requirements consume no headroom. On standard testnet, admission precedes the endpoint identity check inside `create_payment`, so an identity refusal keeps the admitted spend. Mainnet x402 payments use authorization records. Minting follows endpoint, simulation, witness, and health checks. The payment intent is consumed immediately before signed re-simulation.

### Authorization records and recovery

The durable authorization ledger uses the profile's actual Stellar chain in
both build configurations. Mint, claim, consumption, release and total-budget
epochs share the same reducers on Testnet and Mainnet. The profile's canonical
passphrase, request, authenticated current and prepared images, authorization
and submission scope must agree. Invalid profile passphrases refuse before
ledger, settled-write, pending-write and signed-intent filesystem and key effects.
Inspection and hydration also validate the profile, including on an empty store.

These storage records and accounting receipts grant no signing authority.
Approval storage supports protected profiles on both chains. Memory-only operation recorders refuse
authorization minting and held-lock execution with `UnexpectedState`.

Every new durable approval retains its authenticated operation's opening chain
and protected setting. Legacy mainnet origin remains supported; ambiguous testnet
origin refuses. Full operations and tombstones must match intent and origin.
Missing links require a closure marker and released consent payload, including
historical Pending rows. Approval pruning runs before operation pruning.
Profile-derived approval IDs are checked independently of operation retention,
including prepared images and held transactions.

Opening, consent, evidence reservation and approval use require agreement with
current protected requirements. Standard-setting admission or a changed setting
returns `BusinessIdConflict`; caller chain disagreement returns `ChainMismatch`.
New and repeated consent require a nonterminal full operation and no closure marker.
Status and retained revocation remain available after switching testnet to standard.
Consent and revocation require existing authenticated state under the window lock;
absent state creates no key, generation, window image or audit row.

Minting creates an authorization under the state lock.
Its holds reserve spending capacity separately from transaction accounting entries; a digest binds the reservation facts to that authorization.
Durable admission counts total-budget holds until a committed transition removes them.
Loading policy state counts them as they would remain after processing expiry at the current store time.
Ordinary authorization holds affect admission; legacy reconciliation and confirmation process transaction accounting entries.

A signing claim moves an open record to `Claimed`, records its time and preserves holds.
Expiry converts claimed or exposed holds to confirmed spend on the authorization's chain, preserving each epoch.
Claimed spend uses the claim time; exposed but unclaimed spend uses mint time.
Ordinary windows age converted spend out. Total-budget spend remains counted until
checked failure or non-inclusion releases that authorization's total holds or rows.
Other authorizations stay charged; other claimed holds remain ordinary spend.
Transaction consumption turns holds into submission pending records;
Soroban consumption records confirmed authorized spend.

An authorization can link one attempt of a retained, unfinished operation, within that operation's attempt allowance.
Consumption marks the linked record `used`.
Expiry marks an unclaimed, unexposed record `unused` and releases its reservation unconditionally (`Always`) as `proved_unspent`.
Invalidation does the same, except while the record links a live operation; that operation's own step then releases it.
Every sweep and reset also releases such invalidated records that have no release row, if they record native amounts.
Claimed or exposed records receive neither change.
A release records why: `proved_unspent` means nothing was spent, `settled` means spending settled, `unknown` means an operator cleared an unknown outcome, and `retired_unused` permits reminting unused authority.
Its bound specifies the first ledger or close time at which release applies, or `Always` for unconditional release.
It also records the observed ledger and the commit that wrote it.

Consumption rereads the policy pin under the lock and checks profile and chain.
A second consume refuses without rewriting the store. Consumption accepts open
and claimed records. Invalidation changes only an open record before expiry.
Claimed, settled or expired records return `Ok(false)`; that result can still commit an expiry sweep.

Settled history remains through retention and while its authority remains presentable;
open and claimed records are not pruned.
Unreleased value-holding and fee-holding authorizations also remain, regardless of age or operation linkage.
Unresolved protected or ambiguous classic pair owners stay until a matching checked pair release exists.
Pruning and reset first backfill verified legacy decisions into checked pair releases;
settled records whose backfill fails remain retained.

Reset preconditions belong to Reset authority under [Persisted window-state store](#persisted-window-state-store).
After those checks, reset keeps presentable authority and unreleased or unresolved records.
It releases unused invalidated authorizations and sweeps expired, unclaimed, unexposed ones to `proved_unspent` before removing eligible records whose authority has ended, preserving live operation links, unreleased links and unresolved protected or ambiguous classic owners.
The committed reset retains native coverage or establishes it at the successor generation, raising the close-time floor to at least 300 seconds after the store clock when establishing coverage.
It settles expired capacity holders and preserves claimed or exposed total usage.
Removing records with bounded release rows raises the retained admissible floors.
An approval nonce remains single use while its approval is presentable, through pruning and reset.

Checked message mint, consume and receipt validation bind the actual chain.
The SEP-10 library accepts a Testnet receipt in both builds; a Mainnet receipt exists only with `mainnet-write`.
The x402 identity library can authorize a challenge on testnet in both builds. Mainnet authorization requires `mainnet-write`.
It matches the endpoint host to the web-auth domain before preparation.
The receipt binds the domain and the preparation seals the endpoint for submission.

`resolve_message_sign` reads the clock before checking both consumers, verified policy and enablement,
intent network, approval binding and lifetime, audit readiness, and enablement agreement before
minting. The Message record binds the home domain, web-auth domain, server key,
challenge digest, ephemeral key, policy, enablement, and captured policy or approval authority. It reserves
no value. The Message authorization is consumed before the SEP-10 signature.
`consume_message_sign` consumes the authorization and returns
`MessageUseReceipt`. The receipt carries the bound facts and owns the audit
lease. Borrowed challenge validation checks both network IDs, the retained chain,
consumer, lifetime, content, key, domains and exact G client account.
It neither signs nor consumes another durable use. Prepared SEP-10 state moves
into completion; the owned receipt moves into payment proofs afterward.
Continuation checks the receipt's profile, chain and claim-store path before RPC.

The authenticated payment continues its used Message record with one Soroban
intent. The intent permits one payload-release child under the same approval.
The payment intent is consumed before the signed simulation. The submit
authorization is consumed before payload release.

A successful consume makes the Message record Used.
A profile, chain or claim-store mismatch returns before audit access, store consumption or cleanup.
After ownership admission, UnknownAuthorization skips cleanup entirely.
Other refusals attempt shared invalidation: a settled record stays settled and legitimate expiry maintenance may commit.
Cleanup failure never replaces the primary refusal.

The authorized SEP-10 completion refuses an unreadable clock and verifies its own
signature before submission. Its precondition labels for these refusals are
`clock_unavailable` and `signature_invalid`. The `Debug` output of
`MessageUseReceipt` shows only its domain, identifier, and home domain.
`CheckedIdentityInputs` shows only the profile, and `PreparedEphemeralAuth`
shows only its account and home domain. The verified session redacts its JWT to
the first and last eight characters.

An approval held by a submission receipt reports `policy.approval_consumed`. So
does a live consumed approval on standard testnet, or a proof of another
operation on a protected profile. There, a repeated proof of a completed payment
reports `policy.approval_required`.
If recording fails after authorization consumption, the wallet keeps the
receipt and reports an unknown outcome. The same `business_id` returns the
stored outcome. Reusing the approval under another `business_id` returns
`policy.approval_consumed`. Check the receipt before retrying.
`submission.record_unavailable` retains its own meaning. Existing ownership of
signed bytes refuses with `submission.tx_already_submitted`.
Authorization operations share `stellar_agent_network::clock::now_ms`. Clock failure reports
`wallet.clock_error`. Every MPP command and tool, `profile reset-mpp-state`
included, reads that clock before its first effect. Every MPP check of the call
uses that time, except in a charge commit. The commit reads the clock again
after the key store calls before the claim, and its last approval check, claim
and signature count from there. The payer key loads after these checks, so a wait
for that key is not counted. The MCP dispatch gate and the window store read
their own.
A witness bound to another envelope or intent reports
`network.witness_unavailable` with `WitnessUnavailableReason::EnvelopeMismatch { part }`.
The message contains "cross-check refused: the transaction's {part} does not
match the observations the witness compares".
In `stellar_x402_create_payment` it follows a "payment withheld" prefix that
names the withholding stage.
The `{part}` is `source`, `sequence`, `operation`, `memo`, `value`, `envelope`,
or `authorization`. The wallet refuses signing and sending.
The message tells the operator to build the action again.

The Protected integrity and Reset authority bullets under
[Persisted window-state store](#persisted-window-state-store) define integrity errors and reset blockers for both chains and builds.
The [reset command contract](../cli-reference/profile-and-governance.md#profile-reset-window-state-name---reason-reason) owns signer selection and signature refusals.
Every store caller verifies reset authority under the lock before its recorder runs.
The signed statement binds a fresh store-generated challenge.
The profile name must match the name encoded in its owner keyring reference; see [owner key configuration](../profiles.md#rotate-the-policy-owner).
A newer authenticated format refuses reset with `profile.reset_window_state_newer_version`; use a build that understands it.

Reset also refuses while a signed intent stands, with `submission.record_unavailable`, and changes nothing.

### Operation records

A retained operation record holds one value call under the caller's business
id on its actual Stellar chain. A business id has 1 to 64 bytes, each from
0x21 to 0x7E. An empty id refuses with `validation.business_id_required` and
any other malformed id with `validation.business_id_invalid`. Shared entry
requires a business id on every protected profile, mainnet or protected
testnet. The retained records and tombstones of a profile share one business
id namespace across protection settings and hold each id at most once. A
business id is reusable only after its tombstone leaves the window.

#### Provenance, wire version 20, and ephemeral state

Every new operation record carries explicit version-1 `OperationProvenance`
naming its opening chain and effective `ProtectionSetting` derived by
`ProtectionRequirements::derive`. Explicit provenance requires window wire
version 20 or later and raises the committed floor to at least 20 permanently across
compaction, removal, reset, and prepared successors. Older binaries capped
at version 19 refuse newly written version-20 windows with
`UnsupportedVersion`. Legacy mainnet records and tombstones without explicit
provenance normalize in memory to version 0 (`stellar:mainnet`,
`mainnet-equivalent`) only when the authenticated window scope proves
mainnet. With no authenticated chain scope, absent provenance returns
`ChainUnverifiable`, including on protected profiles in either build.
Its validation code is `policy.window_chain_unverifiable`.
With an authenticated non-mainnet scope, absent provenance fails validation
as `Invalid`. Protected profile reads and writes translate that error to
`ProtectedStateUnverifiable { defect: Malformed }`
(`policy.window_state_unverifiable`) in either build; standard testnet keeps `Invalid`.
CLI reset renders both protected refusals as error envelopes with `ok: false`
and the corresponding `error.code`; each message carries the no-recovery notice once.
Readers never guess provenance from the caller's current profile.

Changing a profile's protection setting never rewrites, upgrades, or erases
stored provenance. Replay, lookup, and status projection return the original
identity and stored provenance from the authenticated image. Calling
`begin_attempt` when the profile's current setting differs from the stored
setting refuses with `operation.business_id_conflict` before minting or
adopting authority, while chain or passphrase disagreement keeps its chain
refusal. Compaction copies provenance verbatim, including absence for legacy
mainnet records, and preserves existing release, receipt, and accounting
eligibility checks.

In the library layer, `OperationRecorder::new` retains records for a
supplied business id on mainnet, protected testnet, and standard testnet.
Standard testnet requests without a business id run through process-local
`EphemeralOperations` attached to `OperationRecorder::ephemeral` and
`OperationStatus::ephemeral`. Both backends execute the same session engine
and transition edges. Ephemeral state stays in memory at format version 20,
opens each request under a fresh `OperationId` with `business_id: None`, and
discards on drop. A finished ephemeral record that compaction would turn into
a tombstone leaves the memory image in the same step, under the same
retention, cap and eligibility rules as a retained record. It never writes
files, locks, keyring entries, counters, or tombstones, and it refuses
authorization minting and `run_held` with `UnexpectedState`.

Every authenticated read checks each operation record's profile name on
the current image and prepared successor before selecting one.
Validation returns `Invalid` for another name.
Authenticated reads and writes for protected profiles translate that error into
`ProtectedStateUnverifiable { defect: Malformed }`
(`policy.window_state_unverifiable`) in either build.
Standard testnet profiles keep generic `Invalid`. Approval records retain
their protected opening origin on either chain. New approvals and consent
require a protected current profile; retained revocation also permits standard testnet.
Approval transactions validate chain scope before creating a directory or lock.
Under the held lock, they read and authenticate the existing image once,
without retrying deletion. Evidence reservation validates scope before
checking the current protection setting. Status
projections carry the stored provenance to library callers only; the CLI and
MCP status JSON has no provenance member.

Protected classic writes retain operation records. Standard testnet echoes business ids without retaining records.
Status inspection
of records already retained is separate: `tx status`,
`stellar_transaction_status` and `tx receipt clear` select retained records
and tombstones on both chains, whichever producer wrote them.

The record stores the intent slot: an envelope hash, a canonical intent or an
x402 intent, each with the caller's intent digest. Opening a known
business id returns the record to resume, the result of an ended record, or
`Conflict` for another operation kind, slot kind or digest. A tombstone keeps
the slot kind and the digest. An authenticated x402 record also stores its home
domain. The digest it is compared by, which its approval and its tombstone keep,
is the authenticated approval subject over that domain. The slot keeps the
payment's own digest, which the native floor accounting matches with the
authorization. A record of the authenticated tool without a home domain answers
a retry with `Conflict`; its status and recovery stay available. A record over an envelope keeps
the stored envelope on retry, and another envelope for it refuses with
`operation.business_id_conflict`.

The states are `prepared`, `awaiting_approval`, `authorized`, `sending`,
`not_sent`, `sent_outcome_unknown`, `payload_released`, `succeeded`, `failed`,
`not_included`, `expired` and `cancelled`. One edge table admits each step,
and every other edge refuses with `internal.unexpected_state`. `prepared` and
`awaiting_approval` wait for authority; at most 16 records wait at once.
`not_included` admits a further attempt, up to eight; an attempt while one is
open refuses with `operation.attempt_open` and a ninth with
`operation.attempt_limit`.

An operation step expires a linked open authorization and adopts its waiting
record into `authorized` in one commit. A writer that keeps no operation audit
leaves every authorization linked to a record that has not ended untouched,
holds included, until an operation step runs. An exposure needs its
authorization claimed or used, and no releasing row is written for an
authorization an exposure names. A `sending` attempt without an exposure moves
to `not_sent` once its authorization has left `Open` without ever being claimed.
A claimed attempt without an exposure stays `sending`. A remint retires an
unused, unexposed authorization with a `retired_unused` row in the commit that
mints its successor; an exposed authorization refuses retirement. An approval
nonce carries a remint only while every earlier authorization under it was
never claimed and no exposure names it. For a canonical operation it also
carries a successor attempt when every other earlier authorization under it
is neither open nor claimed and belongs to an attempt of that operation with
a checked non-inclusion and its projection marker. Any other holder refuses
with `approval_nonce_reused`, and the ninth attempt refuses with
`operation.attempt_limit`. Once an operation ends, every linked
authorization that was never claimed and is not exposed gets a
`proved_unspent` row in that commit.

Protected value operations open, advance and replay these records. The MCP
tools `stellar_pay`, `stellar_create_account`, `stellar_claim` and
`stellar_trustline` with their commits name each call with its business id.
So do both x402 payment tools and the CLI verbs `pay`, `claim`, `trustline`
and sponsored `accounts create`. A classic call builds its canonical intent from
the chain, the source, the verified policy digest, the fee bound, the memo and
the operation's own facts. The sequence, the time bounds and the exact fee
stay out of it, so every rebuild of one request keeps its digest. A claim's
operation identity binds the balance id and the claimant from the arguments
and the profile instead, under its own label. The amount and the asset its
build reads are execution facts. The lookup runs after the argument and
endpoint refusals and before any build, and in the CLI before the
confirmation ceremony. A claim looks its id up before the balance read and
the predicate check. A matching retained record answers with its stored state and a
waiting envelope record yields its stored envelope. On protected profiles the MCP tools
`stellar_pay`, `stellar_create_account`, `stellar_trustline` and
`stellar_claim` look the id up by their canonical intent. A payment through a
toolset looks the id up the same way, so either route resumes the record the
first preparation opened, `Canonical` or `Envelope`. Under a new id both payment routes store canonical intent.
Toolset commits retain the original envelope as invocation proof.
After the policy gate they open a `Canonical` slot of the full intent, a
claim's asset and amount included, with the governing decision of the
preparation and its commit. On standard testnet no MCP tool opens a record. Under an
approval requirement that decision's lifetime is the record's waiting
interval, and the approval binds the intent digest. A
payment entry queued after that interval opened, as on a retry after a crash
before the first approval record opened, keeps the decision's whole lifetime
and ends with the interval, because consent to the intent must span that
lifetime. A crash after the approval record's reservation and before its
inbox insert ends the business id instead when the payment's own rules
require that approval, as `audit-log-recovery.md` describes. The envelope
the payment preparation stores carries a deadline before that decision's end,
from `canonical_max_time_s`, the bound `rebuild_canonical` applies. The
payment producer keeps its recovery binding keyed by the prepared envelope's
hash, which the canonical record also stores, and its new inbox entry binds
the intent digest. An unknown id of the CLI verb `pay`, `claim`,
`trustline`, or sponsored `accounts create` opens a `Canonical` slot with
the full intent, the policy decision and the unsigned envelope just built; a
claim's intent takes the exact facts of the balance successfully compared with the oracle before staging.

On the envelope route a classic commit reads its record before it verifies the approval, rebuilds
the envelope or consumes the nonce. One window read yields the record under
the id and every record that binds the supplied envelope's hash. An id
without a record, or an envelope that only other ids bind, refuses with
`operation.business_id_mismatch`. A record under the id that binds another
envelope, or none, refuses with `operation.business_id_conflict`. A tombstone
answers only when it holds an envelope slot whose digest is the identity of the
intent the supplied envelope decodes to. That identity is computed under the
current policy, with the envelope's fee or the cap bound as the fee bound. Any
other tombstone refuses with that conflict. A claim checks any supplied source
and balance ID against the decoded envelope before lookup. A mismatch returns
`simulation.divergence`. An account creation checks its source the same way, before
the endpoint probe. Before returning a replay, MCP rebuilds
payments, account creations and trustlines from caller terms using the envelope's
sequence, fee and original bounds. An expired deadline is valid for comparison.
A difference returns `simulation.divergence`. This read takes no lock and writes
nothing. A continuing record runs the gates and is checked again under the recorder.

A protected commit of those four MCP tools checks the chain before looking up
the id or probing the endpoint, even for an absent or malformed id.
It reads the record under a valid id without a lock. A `Canonical` record takes
the canonical route. Any other record, an unknown id and an unreadable window keep the envelope route above
when the call presents all three fields. A call that omits one answers the
fixed argument refusal for an envelope record, and for a missing, malformed
or unknown id or an unreadable window the id's own refusal. A present value,
empty or zero included, keeps its own refusal. A payment through a toolset selects the same record kind and requires its
original invocation proof. A canonical claim requires the balance ID even with
all three fields. On a canonical record, endpoint probing precedes target lookup
and retained-state answers.
For toolset payments, a matching live preparation already consumed returns `nonce.replayed` when its canonical operation resumes, before envelope binding and queueing.
An unreadable clock for a matching consumed preparation returns `wallet.clock_error` without queueing or consuming the nonce.
Every other resumable toolset payment must bind the presented envelope, or the call refuses with
`operation.business_id_conflict` and sends nothing. Consent binds stored intent,
and one open attempt holds across both routes. After the argument checks and the endpoint
probe, the canonical route looks the id up under the recorder. The commit's
lasting arguments must name the stored intent of the tool's own kind: the
payment's source, destination, asset, amount and memo, the account and the
destination and starting balance, the trustline account, or the claim's
balance and claimant. Any other refuses with
`operation.business_id_conflict`, also against a record that already ran; a
matching record that does no further work answers with its stored state.
After compaction the canonical payment compares the caller's terms under the current policy with the retained digest.
It tries the current fee cap and, when available, the fee in the envelope.
An unmatched digest can reflect a changed policy or cap. MCP warns that the operation may have paid and directs the caller to `stellar_transaction_status`.
A compacted canonical trustline change also checks the holder and compares the intent digest under the current policy.
A missing or mismatched envelope returns `operation.business_id_conflict`.
A compacted canonical claim lacks the asset and amount needed to compare its intent.
It refuses with `operation.business_id_conflict` and directs the caller to `stellar_transaction_status`.
A compacted canonical account creation compares the supplied envelope's identity with the retained digest, and the caller's terms with that envelope.
Without an envelope, or on a difference, it refuses with the same code and direction.
A payment to a G or M address also reads the destination's base account for the policy's identity
criteria and the oracle witness, with the memo requirement and the source
trustline. The route builds through `build_canonical_provisional` using its
catch-up source view, then clips through `finalize_canonical` and obtains
one witness over the final bytes at
the fee per operation of the prepared envelope the record stores, bounded by
the intent's fee bound and the current caps. Its deadline follows
[`canonical_max_time_s`](../../crates/stellar-agent-network/src/operation_entry.rs#L655)
with the supplied authority end.
CLI and MCP callers clip that end to the record's retained execution end;
MCP toolset payments also clip it to the grant's end.
Signing authority expires at its end; a ledger closing exactly at the envelope's `maxTime` may still include the transaction.
The transaction deadline therefore precedes the authority end.
Expiry alone permits no retry; [status recovery](../cli-reference/stellar-ops.md#stellar-agent-tx-status-hash-flags) must prove non-inclusion and update the receipt first.
Both claim routes read the balance before the source and evaluate policy and proof before eligibility.
A canonical claim uses the prepared envelope for policy and rebuilds after the guards.
For payments, trustlines and account creation the policy gate evaluates the rebuilt envelope's arguments with a source read
that requests a trustline intent's trustline, so removing a held trustline
adds no reserve; a payment's source read requests none, as on the envelope
route. A proof verifies
as the consent to the stored intent under the governing decision. The
signing runs `resolve_canonical_tx_sign`, which refuses with
`DeadlineTooFar` a canonical envelope whose deadline does not lie before that
end, and `begin_canonical_attempt`. Direct canonical commits need no protocol nonce.
Toolset commits verify and consume the original invocation proof after audit
readiness and lease acquisition. The lease spans submission through the send,
any oracle reads and the awaited outcome report.
The verified grant also clips the rebuilt deadline; final resolution independently
requires the candidate's deadline to precede the leased grant's end.

Each classic attempt begins before the signature: the mint carries the link to
the next attempt, and the begin commits `authorized` and `sending` in one
commit. A mint whose link names another attempt refuses `PredecessorMismatch`
under the window lock before anything is written; the store never rewrites a
supplied link. The consumption commits the exposure with the attempt still `sending`.
Without an `ExposedIntent` or a signing claim, a refusal before any send ends the attempt as
`not_sent`, with its code and a `proved_unspent` release row.
After a signing claim, `not_sent` neither classifies the authorization unused nor releases its pair.
The consumption's durable exposure record alone does not establish a send.
It rules out a new `not_sent` transition. A failed receipt mark or a missed first send deadline leaves the attempt in `sent_outcome_unknown`.
Existing closed attempts keep their outcome.
A crash after receipt and exposure persistence while still `sending` recovers through `sent_outcome_unknown`, keeping pair ownership and budget holds until checked finality.
A send or a recorder-marked exposed intent ends as `sent_outcome_unknown`
with its transaction hash. Only recovery settles what the network did. An x402
record holds an `X402` slot with the digest the x402 crate computes. Its
attempt begins after the intent mint and before the signature. Its exposure
names the intent authorization, the signed entries' digest and their
expiration ledger. The exposure commits after the intent consumption and
before the signed re-simulation. A returned payload ends it as `payload_released`. The
dispatch-time reconciliation pass of the CLI and the MCP server applies the expiry edges
once, before any work reads a record, on a mainnet profile whose enablement verified and
on a testnet profile whose window retains protected material.

The operator uses `tx receipt clear --acknowledge` for an eligible bounded
receipt after its execution bound. The open hold, latest accounting expiry
or exposed classic attempt supplies the bound, in that order. Each counts as
sent even if the receipt lacks the mark. On either network a recorded zero
bound requires `--acknowledge-unbounded` in any operation state.
Without a window record, a sent untimed receipt of a protected exposure
also needs the flag. Reconciliation refusals still apply.
On either network, an authenticated transaction lookup identifies the operation and attempt.
The attempt's authenticated classic exposure must name the cleared receipt's
envelope; the receipt's unauthenticated transaction hash alone selects no
operation, and another envelope's operation stays untouched.
The clear moves a linked `sent_outcome_unknown` operation to `cancelled` and writes the
last exposed attempt's release row of class `unknown` in the same commit: an
`Always` row for an exposure without `max_time`, or a `CloseTime` row at
`max_time` in milliseconds for one with it.
A timed native release needs an observation at or past that close-time bound
before its reserved stroops stop counting.
`OperationStatus::check_transition` accepts the chains and provenance its
transition owner accepts, so the preflight runs on testnet too; it grants no
mint, sign or send authority.
The clear selects its receipt, hold and linked operation before any
enablement check, then takes the exposure's requirements from
`clear_requirements`. A protected exposure requires a verified enablement and
an oracle `ReadOracle::verify` checks on the exposure's actual chain; an
ambiguous unlinked testnet exposure refuses with `submission.not_clearable`
before any request unless the audit history already holds its clear row. An
unrepresentable `submit_timeout_seconds` refuses with
`validation.config_invalid` before any request.

Cancellation preflight precedes audit writer acquisition, including on resumes.
A refused preflight leaves the audit log, queued rows, receipt and window unchanged.
The clear row precedes the accounting decision and receipt mark; operation cancellation follows.
State-transition refusals report `submission.record_unavailable`.
Other window failures keep their submission codes.
Transition audit append failures keep `audit.append_failed`.
Cancellation reports `audit.chain_key_unavailable` for a missing or poisoned writer.
If cancellation fails after clearing, a rerun with the required flags finishes it.
A cleared receipt with a retained clear row resumes without reconciliation and reports `reservation_released: false`.
The resume refuses with `submission.still_pending` while the time bound of the operation's attempt is open; an
untimed attempt needs `--acknowledge-unbounded`.
The rerun performs no second accounting release or `submission_receipt_cleared` append.
A failed window generation commit can leave an `operation_transition` row.
A retry uses a fresh `CommitId`; the uncommitted row establishes no cancellation or release.

Sequence release, confirmed outcome and budget release require distinct evidence.
Sequence release requires matching verified ledgers with matching close times
strictly beyond the attempt's bound, from the primary endpoint and oracle.
It confirms no outcome, releases no spending budget and admits no successor
under the same business ID.

Confirmed success or failure requires checked agreement from both endpoints.
Checked non-inclusion requires the committed sequence release plus either both
covered lower account sequences or complete paired history coverage.
A successor also requires that checked non-inclusion to reach the receipt.
Bare expiry and `NOT_FOUND`, even from both endpoints, establish none of these releases.

Budget release can follow checked paired non-inclusion before the accounting horizon.
Checked failure releases value and total-budget debits while retaining charged fee.
Accounting expiry leaves the outcome unknown and total-budget debits charged.
Operator clear establishes no chain outcome and grants no retry under the same ID.

A classic `sent_outcome_unknown` attempt settles through a checked recovery
decision, or becomes `cancelled` through the operator clear above.
A plain transition to `expired`, `succeeded`, `failed` or `not_included`
refuses without changing state. The primary endpoint and the oracle must agree in one pass on the
inclusion, or both prove that the transaction never applies. One commit holds
the new state, the agreed outcome or non-inclusion proof, the accounting
disposition, the native release row and one transition audit row. The audit
row names the evidence digest and both deciding ledgers. A decision after the
attempt's accounting expiry commits too: expired rows stay expired and are
neither charged again nor released twice.

These paths retain the operation record and handle the other records as follows:

| Exit from classic unknown outcome | Receipt and window entries | Total-budget debits | Pending audit row and approval |
| --- | --- | --- | --- |
| Agreed success | Receipt repair projects `success` unless it preserves an operator clear. Exposed window entries become confirmed; expired entries stay expired. | Remain charged. | Any pending value-action row stays owed. Spent approval stays spent; terminal-state repair attempts owed consumption. |
| Agreed failure | Receipt repair projects `failed` unless it preserves an operator clear. Exposed `native`-bucket period-cap entries retain the charged fee. Other exposed value amounts, including `unlisted:native`, become zero. Confirmed rate-limit call counts remain. Expired entries stay expired. | The attempt's debits are released. | Any pending value-action row stays owed. Spent approval stays spent; terminal-state repair attempts owed consumption. |
| Agreed non-inclusion | Receipt repair projects `ambiguous` with `accounting.released_on_evidence` unless it preserves an operator clear. Exposed window entries are released. | The attempt's debits are released. | Any pending value-action row stays owed. Spent approval stays spent. A live canonical operation can defer consumption for a successor. |
| Operator clear | Receipt stays as `cleared_by_operator`. Unlinked untimed window entries stop counting. Bounded entries keep their horizon. Classified bound signed-intent window legs retain their ledger-witness horizon; intents without an authenticated purpose or execution bound count indefinitely. | Remain charged. | Any pending value-action row stays owed. Approval is unchanged; deferred consumption remains owed. |

Checked success and failure record a `settled` native release at the outcome ledger.
Checked non-inclusion records a `proved_unspent` native release with bound `Always`.
Receipt projection follows the decision commit and can require a later repair.
An existing `cleared_by_operator` receipt keeps that status with no ledger.
Neither a checked operation transition nor receipt repair appends a value-action settlement row.
Operator clear establishes no chain outcome, revokes no signatures and grants
no retry under the canceled operation's business id.

Disagreement, a pending answer or one endpoint's failed read decides nothing.
The answers that were read stay on the attempt as evidence with a
diagnostic. An endpoint whose transaction retention starts after the
attempt's pre-exposure ledger marks the attempt's history incomplete. That
mark is sticky, and no history non-inclusion is decided on it.

The library recovery report carries attempt identity, scheduling advice,
typed chain results and the authenticated settlement reference. Writer,
identity and store refusals retain their codes and any subsequently verified
state. An unavailable state read is explicit. Receipt display data and a
scheduling label supply no settlement authority.

One recovery call uses at most four shared requests and 24 attempt requests
within 20 seconds. Ledger scans resume from the stored next unread ledger.
The target is recomputed on each run. A complete-history decision requires
a durable scan end and a later covering transaction pair. Reports preserve
the existing proof without adding an interval binding.

An explicit status retry reserves one new run for a stopped attempt with
interpreted metadata, no live lease and a clock at or after its stored times.
Its reservation write sets the run count to one and the stop count to zero,
so the one-to-sixteen invariant holds and no separate counter write exists.
It keeps the saved scan only after a request budget, deadline or
interruption stop. History loss stays sticky because it lives outside the
run record.

The same call releases native obligations after its shared prefix and before
any classic attempt. Candidates are exposed x402 entries and terminal classic
attempts whose authorization has no release row and no checked decision. A
store with candidates and no classic work still reads the prefix, so x402-only
and terminal-only stores free capacity. Each release uses the smaller paired
ledger and the smaller paired close time, never the local clock or one
endpoint. It commits through the window's own strict due check and atomic
release, without the operator's clear. An untimed terminal classic obligation
has no automatic release. Receipt clear cancels only unknown operations;
it supplies no missing native release for an already terminal operation.
Targeted status releases only its own attempt's
obligation. Releases take no classic slot. Each starts only before the call
deadline and while both observations are fresh; a committed release stands
when a later one refuses.

Ordinary status and dispatch respect the stored retry class and time.
Automatic work resumes on a later eligible call; there is no background timer.
An explicit stop requires the reported configuration, record or evidence to
be resolved. Sixteen spent reservations stop automatic recovery until an
explicit status retry. That retry collects evidence only and sends nothing.

A further attempt needs the last attempt's checked non-inclusion, projected
onto its receipt; otherwise it refuses with `recovery.retry_refused`. The new
attempt's authorization must carry the predecessor's policy digest and
sequence, whether it is minted with the attempt or linked earlier. Another
policy refuses with `internal.unexpected_state`.

`OperationStatus::submission_progress` reads one authenticated image for an
exact classic exposure hash, including historical and terminal attempts.
It reports ordinary recovery runnability, projection provenance and persisted
predecessor eligibility separately. Eligibility means the predecessor permits
trying a suitable successor. Admission still checks the prospective envelope,
fresh authorization, approval nonce and current policy pin under its lock.
A fresh owner approval can authorize that successor. An absent historical
execution end is supplied by the new authority; a recorded end stays fixed.

Library transaction status returns this progress after recovery and receipt
repair. A refused current repair marks display pending even if the decision's
authenticated acknowledgement is already true. That display flag changes no
successor permission, receipt claim or stored schema. A later successful
`tx status` repair clears the display flag. Missing provenance stays named;
unreadable authenticated state returns the existing typed status error.
Missing history, expired authority and the eight-attempt limit cannot be
repaired by editing receipts. The CLI and MCP payloads do not carry this
progress. Library callers receive `SubmissionProgress` with its `operation`,
`attempt`, `max_time` and `names_envelope` members. Its transaction-hash,
exposure, recovery, projection, retry and disagreement fields are
crate-internal.

Status selects its target from one authenticated image before recovery and reads another image after reconciliation and receipt repair for its response.
These inspection reads take no window, audit-writer or inbox lock, write nothing, and retry generation races.
A business id selects a retained record before its compacted record.
A supplied hash must match a retained classic exposure or the compacted result hash.
Without a hash, a business id selects the latest exposed classic attempt; a compacted record selects no exposure.
The projection carries stored facts, without amounts, a next action, or a recovery outcome.
[Status output](../cli-reference/stellar-ops.md#stellar-agent-tx-status-hash-flags) defines protected-testnet behavior and recovery results.
A failed stored-id read runs only legacy reconciliation and logs the failure once.
A failed witness health read saves neither the pass timestamp nor its outcome class.

A new record refuses with `operation.capacity` when its envelope, intent slot
or record exceeds its bound, when 16 records wait, or when the committed file
reached 1,048,576 bytes. One record stays within 192,685 bytes. Free text is
measured in serialized bytes; an overlong text keeps its SHA-256 hex digest
and `truncated: true`. A record keeps its first history entry and the latest
31, up to eight evidence rows per attempt, and up to 36 commit identifiers.
Later steps do not reapply record or file capacity limits.
Attempt envelopes remain bounded to 8,192 bytes and refuse with
`operation.capacity` detail `envelope_size` when oversized.

An ended record stays for seven days, and at most 256 stay. A record whose
linked authorizations lack a release row or keep an unresolved protected or
ambiguous classic pair stays until released, beyond
that cap. A compacted record leaves a tombstone with its business id,
provenance, slot kind, digest and result for 30 days, at most 1,024. The
oldest eligible entry leaves first.

Every removal of a release row with a ledger or close-time bound raises the
window's admissible floors to at least that bound in the same commit. An
`Always` row raises nothing. Floors never decrease. A window reset keeps
both, raised by the release bounds of the records it drops.

The native coverage marker `{ since_generation, since_ms }` is an
authenticated store field. While it is present, the file retains every
value-holding or fee-holding authorization without a release row. Every
other removed row had no native effect, proved release, or raised a floor.
A removal of an unreleased value-holding or
fee-holding row clears the marker. A write that finds no marker, including
the first write of a fresh file, the first write after an upgrade and a
reset successor, establishes one. A payment writes the window only after its
floor read, so `FloorSource::read` makes that write for a caller that passed its
halt check and may write (`write_admitted`). `ensure_native_coverage` takes the
window lock, returns the verified file when the marker is present, and otherwise
commits an unchanged successor through `commit_generation`. The projection uses
that verified image and refuses while the observed ledger lies below the marker's
close-time floor. Build-only, sign-only and submit-only runs do not establish
the marker. The marker covers one profile's file and does not know what another profile
of the same account signs. The establishing write raises the close-time floor to at least
300,000 ms past the store clock, the longest on-chain validity a mainnet
signing path allows: 120 s for a classic envelope and 60 ledgers for an x402
intent. That floor bounds an obligation an earlier history signed before the
marker. A transaction signed before the marker by a host whose clock later
moved backward lies outside the coverage guarantee.

Reset refuses with `reset.operations_open` while a record has not ended once
the expiry edges apply at the store clock, before either callback and before
any write. The successor keeps the records and tombstones as stored, so an
expiry the reset counted is committed by the next operation step with its
audit row. It also keeps every linked authorization without a release row.

Each step appends an `operation_transition` audit row, and each commit that
adds evidence or stores a sequence release (a first release, or a matched
release that upgrades an unmatched one) appends one `operation_evidence` row,
before the window write. A failed append refuses with `audit.append_failed`
and commits nothing. Each try draws a fresh 16-byte random commit identifier.
Evidence rows take contiguous sequence numbers from the record's watermark. A
chain observation writes no audit row.

Recovery releases a classic source sequence only when both independent endpoints observe a ledger closing strictly after its positive time bound in one pass.
The operation keeps its unknown outcome and budget hold.
Missing pre-exposure provenance or pruned history sets a persistent history-incomplete flag; pruning alone proves no expiry.

### Approval records

The window file authenticates one durable record per protected approval on its actual chain. Its
identity hashes a domain label, the length-prefixed profile and the nonce. The
record links one operation and its intent digest, and names the approval kind
and subject binding. Opening a pending record links its prepared operation and
records the awaiting-approval edge with its audit row in one generation
commit. An identical open returns the same record; conflicting nonce or
operation identities refuse.

Stored states are `pending`, `consumed` and `revoked`. Expiry is derived from
the clocks and never stored as a state. The waiting clock keeps the signed
inbox creation and expiry times. Waiting expiry equals creation plus the rule
lifetime, between 1 and 86,400,000 milliseconds. Consent records the receipt's
verified time and fixes execution expiry at consent plus the smaller of
900,000 milliseconds and the rule lifetime. Both windows exclude their expiry
boundary. Consent before creation or at the waiting boundary refuses. The same
receipt digest is idempotent; another consent refuses. Retries and remints
extend neither clock.

Transaction and Soroban resolvers read authenticated approval facts before
checking witness bounds. A missing record refuses first with
`approval_not_found`, so no gate admits an approval on inbox material alone.
A retained record refuses in this order: revoked, consumed by another
operation, unconsented while waiting, expired, then bound to another
operation.
Expiry includes a released payload, time before consent, and the execution
boundary. Envelope approvals also expire at their signed pending boundary.
Nonce, kind, subject, signed times, policy digest and receipt digest each
have a distinct refusal. Receipt mismatches use `approval_receipt_mismatch`
under `network.protected_authorization_refused`.

The MCP protected commit gate admits a supplied nonce from the durable record
alone. A submission receipt holding the nonce refuses first, and an
unreadable receipt store refuses before any record read. The gate then runs
`verify_durable_approval` over the record's facts, its recorded attestation and
the admitted operation ID. Its decision time is the protected authorization clock of
the resolver and the mint, raised to the consent evidence floor for a kind
that enforces delivery. Expiry is decided at that time, so clock rollback can
revive an observed expiry because no durable watermark is stored. The verified record
must link the operation the call admitted before the gate: the classic early
lookup's continuing record, or the operation an x402 call opens. Another
operation refuses with `policy.approval_consumed`, and a call without an
admitted operation refuses uniformly. A revoked record renders
`approval.revoked` through the redacted wallet-error envelope. The inbox is
read only after a failed proof or without an attestation, to report a live
rejection. The delivery
checks of the consent's kind follow the verified proof.

The mint repeats the state checks under the window lock after checking the
chain. It inspects existing authenticated state without creating a key, before
the remaining prechecks. Failed prechecks create no window key or state file.
Policy authority reads no approval record. An approval mint without its
record refuses with `approval_not_found`, also in a store without a file,
before the window key exists.

The SEP-10 message signing keeps its own checks first, then compares the
record with the operation its request names, `approval_operation`. Without
that identity no record matches, and the mint never runs. The message
consumes the record for that operation in the mint's generation. It stores no
operation link and adopts no authority, so the operation keeps waiting. A
second message under the same approval refuses with `approval_nonce_reused`.
The authenticated payment then continues the used message record. A later
revocation refuses it with `approval_revoked`, at the resolver and at the
mint's continuation check under the window lock, so no payment authorization
is minted after the revocation. The message authorization minted before the
revocation keeps its lifetime, but its consumption checks revocation under the
window lock and refuses with `approval_revoked`. Every other check still runs, expiry and a
released payload included, and the mint caps the payment at the record bound. On the
operation route the handle names the identity: a raw mint carrying
`approval_operation`, or an `operation` link to another operation, refuses
with `internal.unexpected_state` before any read. A link to the handle's own
operation passes.

The first mint consumes the approval in the authorization's generation commit.
Only the linked operation can remint within the execution window. A missing
operation link or another operation refuses with `approval_nonce_reused`. The
record protects single use independently of retained authorization history.
Pending records without consent refuse with `approval_consent_missing` while
the waiting window is open. After the waiting window closes, they refuse with
`approval_expired`.
Revocation records its time and refuses later first mints, unused-carrier
remints, and child mints under used parents at the durable check with
`approval_revoked`, before expiry refusal. An authorization minted before the
revocation refuses with `approval_revoked` under the window lock, at its
signing claim and at its consumption, in every domain. The refusal under the
lock writes nothing: the record stays open or claimed, and its holds keep its
spend counted. A refused message signing consumption is then cleaned up:
`consume_message_sign` invalidates the record with `consume_refused`, so it
reads `invalidated`. A pending record is revoked at any
time, including after its waiting expiry or operation closure. New or repeated
consent requires a nonterminal full operation and no approval closure marker.
A consent commit under a revoked record refuses with `approval.revoked`. A consumed record is
revoked only inside its window. Every approval
authorization with a retained durable record, including a child, ends by the
durable consent bound and any earlier signed envelope-approval expiry.
Operation adoption uses the same bound
without renewing an earlier execution expiry. Consent alone leaves the operation
awaiting approval until a linked mint supplies authority.
The recorder creates no operation transition or audit row.

A waiting operation survives its waiting expiry while its linked intent approval has unrevoked consent with a retained payload and an unexpired execution window.
The sweep and first-attempt admission check the same authenticated record under `WindowStoreLock`.
Execution expiry is exclusive. Released payloads, unconsented records, and envelope approvals keep the waiting-expiry rule.
Consented waiting operations continue to count toward the 16-record capacity limit.

For a canonical slot, transaction resolution validates the stored intent against the current chain, signing account, and signed policy.
It matches the candidate envelope and rereads a claimable balance through the primary client.
Canonical claim construction follows a successful whole-record comparison with the
second endpoint. The immutable bound witness owns that record and its selected source.
Every rebuild and final resolution compare the stored claim facts with this evidence;
the independent primary reread is an additional check.
In final resolution, the witness oracle and envelope-subject checks precede the
bound claim-evidence check so missing-oracle and wrong-subject refusals keep
their own preconditions.
Missing bound claim evidence refuses before authorization. A differing witnessed
record refuses with `simulation.divergence`, preserving the retained operation and approval.
Changed facts require a new business ID.
The shared single-key reader rejects wrong keys, internal IDs, entry kinds,
malformed XDR and extra entries with `protocol.xdr_codec_failed` on ordinary reads.
In resolution these wrong-record errors map to `intent_mismatch`; endpoint failures
keep `endpoint_unavailable`. An empty result remains absence.
Strict asset validation precedes trustline lookup and witnessing: ASCII alphanumeric
codes use trailing zero padding and canonical width, 1-4 or 5-12 characters.
Canonical and legacy MCP commits check current issued-asset trustline eligibility
and include the fetched trustline in their witness. Legacy preparation remains unwitnessed.
These shared checks accept testnet identity and protection requirements.
The approval subject is the reconstructed intent digest. The signing binding keeps the exact unsigned envelope hash.
Intent approval authority ends at the earlier of execution expiry and the captured decision end.
The signed waiting-expiry getter retains its original meaning.

A canonical authorization carries its intent digest, operation link, and predecessor in its sealed header and signing claim.
The mint compares the digest with the stored slot and the predecessor with the latest attempt's authorization under the window lock.
`resolve_canonical_tx_sign` runs every resolution check and mints nothing. `begin_canonical_attempt` mints the checked request inside the operation's attempt begin, so the authorization, the approval's consumption and the `sending` attempt commit in one generation or not at all.
`resolve_tx_sign` refuses a canonical operation with `intent_mismatch`.
The public mint refuses with `intent_mismatch` before any write a request whose link or approval operation names one.
After the preceding restriction, source and fee checks pass, a candidate field that differs from stored intent refuses with `intent_divergence`.
A claim whose reread claimable balance differs in asset or amount or no longer exists also refuses with `intent_divergence`.
The MCP toolset entry checks its clipped candidate before leasing or consuming the nonce.
Clock failures keep `wallet.clock_error`; refused preconditions are logged under `canonical_commit` before their public error is rendered.
A begin mint whose intent digest differs from the stored slot refuses with `intent_divergence` too.
That precondition renders `simulation.divergence` from the resolver error and from `operation_refusal`; every other precondition keeps `network.protected_authorization_refused`.
Under a canonical preparation, `lookup_canonical` answers an envelope record of the same identity with its stored envelope or its replay.
The record stays an envelope record, so a rebuilt envelope with a fresh sequence refuses at its attempt with `operation.business_id_conflict`.
The x402 parent retains its separate meaning. Malformed canonical content refuses resolution while lifecycle operations remain available.
The CLI verbs `pay`, `claim`, `trustline` and sponsored `accounts create` create canonical slots.
On protected profiles, the MCP payment, create-account, trustline and claim tools create canonical slots. A payment through a toolset also creates a canonical slot. Both x402 payment tools create `X402` slots. Standard testnet creates no slot.
A CLI run of a canonical record shows the stored intent at the confirmation, whose challenge is the stored envelope.
Before the ceremony, the confirmation requires the durable record's subject to equal the stored intent digest and the entry's challenge subject to equal the stored envelope's subject.
After confirmation, the CLI checks endpoint readiness, then rebuilds using the current source sequence, the selected fee and a fresh deadline.
It obtains the oracle witness over those final envelope bytes.
Without `--fee`, `pay`, `claim`, sponsored `accounts create`, and `trustline` use the profile's current `classic_fee_per_op_stroops`, else 100. A fee above the smaller of the intent's fee bound and the current cap refuses with `fees.percentile_exceeds_cap` before any side effect.
The rebuild uses the [canonical deadline rule](#operation-records), including its authority and retained execution bounds.
It resolves signing authority before beginning the attempt; a refused begin leaves no minted authorization to invalidate.
An envelope record signs its stored envelope without rebuilding.
A CLI divergence renders `simulation.divergence` with the sentence that the signature was withheld and nothing was sent.
A published consent of a canonical record completes as a consent to the stored intent, on `approve --id` and at the confirmation.
A direct MCP commit of a canonical record needs no process nonce, envelope or expiry from the caller.
The commit fetches a fresh source account with sequence catch-up and reuses that view and the prepared fee through deadline finalization, then obtains one oracle witness over the final bytes.
Before writing, begin verifies that those bytes match the pending authorization.

The shared staging helpers can open canonical records with the full intent digest
and the prepare audit decision. A retained claim retry uses its stored asset and
amount for identity lookup before any balance read. Reuse then requires those
facts to equal the newly witnessed record, without replacing the stored intent or approval.
A compacted partial claim refuses with
`operation.business_id_conflict`; inspect the recorded transaction with `tx status`.
Full-facts requests still compare the tombstone digest.

Canonical pending entries use `IntentDigest` before insertion and retain their
original challenge envelope and signed timestamps. Their durable record uses the
signed interval as its rule TTL, including explicit deadline clipping.
Orphan cleanup compares the retained envelope subject, expected kind and subject
convention. It preserves recovery bindings, attestations and durable references.
The MCP payment producer keeps its separate payment-recovery path.

The authenticated intent handoff resolves the inbox nonce, approval record and
operation link from one verified image. It checks the full slot against the
admitted chain, source and current policy, and separately checks the original
challenge envelope. This read grants no signing authority.

Canonical consent renders the lasting intent facts, including the fee bound and
stored claim value, without an exact fee or sequence. CLI confirmation and both
one-shot listener sites carry that authenticated intent. Persistent listeners use
the serving binary's intent lookup capability; the UI has no window-store
dependency. Missing canonical records refuse handoff. Page, challenge and final
assertion use the same intent view digest and the current signed policy.
Standalone `approve --id` and inbox consent show the retained ledger-entry facts
without another witness read or a provenance marker. The wallet checks those facts
against the second endpoint before signing. Canonical labels identify the ledger
entry and selected claimant; they promise neither encoded claim value nor eventual execution.

First consent verifies the V6 attestation and receipt under the request's policy
admission. Its lifetime comes from the signed waiting interval; verification
does not fabricate an execution decision. Recovery preserves the original
waiting timestamps, receipt time and challenge envelope. Fresh, repeated, raced,
stored-page and consumed-assertion completion all verify before exposing a blob.
The inbox and admission are released before durable commit. Written, queued and
recovered audit provenance retain their existing meanings. Envelope consent
continues to use V5. On protected profiles, CLI `pay`, `claim`, `trustline` and sponsored `accounts create`
select canonical preparation. So do the MCP tools `stellar_pay`, `stellar_create_account`,
`stellar_trustline` and `stellar_claim`, including payments through a toolset.
Retained legacy envelope-only records keep envelope consent. On standard testnet no MCP producer
opens a record or selects a canonical preparation. The store wire version is unchanged.

`approve revoke --id <nonce> --profile <name>` resolves the nonce through authenticated status.
Only `ApprovalRecorder::revoke` changes the durable record.
The profile owner can revoke a pending record at any time, also after its waiting expiry or the closure of its operation, and consumed records inside execution, including after inbox collection.
Inbox actions require an authenticated, eligible pending entry and a live unconsented durable record.
An inbox revocation admitted on such a record still revokes it, and appends its row, when the waiting expiry passes before the adapter reads the record again; consent, a consumption, or an operation closure still refuses with `approval.denied`.
When the waiting expiry passes between the inbox entry check and the inbox's first durable lookup, the inbox returns the `expired` view and writes nothing.
No consent can follow: the entry is unattested, and attestation refuses an expired entry.
Signed-origin actions reuse current-policy assertion verification, counter updates and listener identity checks.
The owner revokes a consumed record inside its window whatever the state of its operation, so every later mint under it refuses, a child mint without an operation link included.
Revoked records, and consumed records whose window ended, return secret-free views without a facade call or audit row.
A pending record revokes and appends its row also when its expiry passes between lookup and revoke; a consumed record whose window ends there returns its view without an audit row.
The record's closure time takes the revocation time. Consent, both window clocks, consumption identity, holds and operation history remain intact.

The surface appends `approval_revoked` through tool `approval.revoked` after the state commit.
The row carries the durable record's approval kind, nonce prefix and origin, plus a credential pseudonym for signed-origin requests only.
Every surface names the kind from the authenticated record, so inbox collection leaves the row's kind intact.
The revocation takes effect before its row because it only takes authority away: a process that holds the audit log cannot stop it.
The row goes through the operator-row sink of the consent rows: the keyed writer, or the audit outbox beside a draining holder. A queued row is reported as `audit_row: queued`.
No operation notification accompanies revocation.
If neither the log nor the outbox takes the row, the error carries the code and the cause of that failure and states that the record is revoked. A retry neither appends nor repairs the row.
Concurrent calls can each append because the recorder returns no changed flag.

The CLI mainnet ceremony under an approval rule produces these records.
The ceremony refuses an approval rule without an operation record.
Ordinary CLI admission reads the record by operation before parking an entry.
Without one, it removes only live, unattested value orphans matching the caller's
expected kind, retained envelope subject and subject convention.
Recovery bindings and authenticated durable nonce references exclude removal.
It then parks the new entry and opens the record with the
prepare decision. The open commit sets the operation's waiting expiry to the
earlier of the signed waiting expiry and the envelope's end.
After a refused open, readable status naming no record or another nonce permits
the same classifier to check only this call's candidate. Failed cleanup preserves
the original open error. Successful cleanup allows a validated competing winner
to return. A record that names an unattested
entry runs the ceremony on that entry. A record that names an attested entry
attempts to complete consent from the stored receipt without a ceremony.
Consent requires a nonterminal linked operation and no approval closure marker. After the
attestation, the ceremony releases the inbox and commits the consent under the
window lock alone. That commit appends no audit row and needs no audit writer.
The witness returns only after it. A refused presence or consent keeps entry
and record, and the waiting expiry ends both. A rerun therefore converges on
one nonce per operation. A queued consent row's outbox reference stays in the
payload. A payload without one names its row `written` or `recovered`.

The CLI grants approval authority only from the committed record. Before the
inbox is released, the ceremony keeps the attestation of its entry.
After the consent commit, a submission receipt that names the nonce refuses
with `approval.consumed` before the verifier reads the record, unless its
attempt is a checked non-inclusion of the admitted canonical operation. A
receipt store that cannot be read refuses with `submission.record_unavailable`.
The durable verifier receives the admitted operation ID and checks that attestation against the
record, the requested kind and its envelope or intent subject, the current
policy and the time. For a kind that enforces delivery, the time is raised to the consent evidence floor. A canonical
intent verifies under the fresh decision. A record of another operation
refuses with `approval.consumed`; a missing record refuses with
`approval.not_found`, and a revoked one with `approval.revoked`. This check
reads no inbox, so collecting or locking the inbox after the commit changes
nothing. Each refusal exits 1 before the consent drain and the signer.

MCP payment, create-account, trustline and claim preparations under an
approval rule also open durable records. Each durable producer carries
the retained operation through envelope reuse and returns its linked approval
on retry. After authenticated status and recovery identity checks, a missing or
collected linked entry refuses with `approval.not_found`, including after its waiting expiry.
Without a
link, the create-account, trustline and claim producers remove live unattested
orphans of the expected kind, envelope subject and subject convention.
Unpublished modes then insert the entry, release the inbox, and open the record.
Any recovery binding or
authenticated durable nonce reference excludes removal. Duplicate payload nonces
also exclude removal, so a nonce-wide delete cannot erase a protected duplicate.
A shared producer lock
serializes selection and cleanup in both CLI starts and every durable MCP mode;
consent paths never take it. Its identity is the inbox sibling
`<profile>.producer.lock`. CLI acquisition makes one attempt; MCP acquisition
makes five attempts with 20 milliseconds between attempts.
A preparation that still finds the lock held after those attempts
refuses with `approval.writer_locked`; retry with the same business id. The
approval directory and initial inbox-open failures after entry admission use
the MCP protocol error channel with `approval.store_error`, as inbox insertion
failures do. An unresolved data root refuses at admission with the business
code `profile.halt_unreadable`, before approval-directory resolution.
The open retains the prepare decision and the entry's signed interval as its rule
lifetime. CLI and MCP use one authenticated reconciliation table after opening
or an inbox write failure. Published starts open and reserve before fresh insertion.

| Authenticated outcome | Producer action |
|---|---|
| Neither a record nor a persisted candidate | Return the refusal. A later admitted request may retry. |
| No record, disposable candidate | Replace removes only the candidate classified under authenticated status. Cleanup failure preserves the original refusal. |
| No record, matching recovery binding | Keep the binding and payload. Published payment retry selects their original nonce and clocks read-only. |
| Matching committed record and payload | Keep both after an ambiguous failure. A retry validates the same identity. |
| Another committed winner | Validate the winner, then classify only the losing nonce. Keep bound or attested work. |
| Committed record without its payload | Preserve its record and reservation. Only the original candidate with all matching facts can fill the gap in the same invocation. When winner validation is reached, a missing or collected payload refuses with `approval.not_found` after authenticated status and recovery identity checks, including after its waiting expiry. |
| Status unreadable or outcome unresolved | Preserve potentially referenced work and return the read or open refusal. |

Integrated CLI starts run consent admission before winner validation. An
authenticated expiry refusal from admission remains `approval.expired`, even
when the payload is missing. Admission may reserve evidence before a live
record's missing payload is detected; winner validation does not undo that reservation.

A failed inbox write drops the store and reopens the surviving atomic image.
A failed reopen ends the attempt without another write. Recovery never
compensates from old memory or releases an operation, reservation, exposure,
or spent marker. The two stores have no shared atomic commit. Rejection creates no
durable consent, and signed expiry ends the waiting window. Allow, testnet and
clawback opt-ins keep their existing paths without the approval facade.

Both x402 tools open durable approval records through the same producer lock.
They reuse a linked entry, or classify live unattested orphans by the exact
caller-supplied approval subject before insertion. Authenticated payment subjects
also bind the home domain. Another domain or the other x402 protocol survives cleanup.
MCP cleanup opens the inbox under the producer guard and skips an empty inbox
without reading the cleanup clock. A populated inbox still requires that clock
and authenticated classification. The x402 writer captures its insertion clock
before the producer flow and reuses it for insertion and winner validation.
The message mint carries the call-one operation as its approval identity,
without storing an operation link or authorizing an operation attempt.
Every mint record check and consumption uses the request's operation link,
or its separate approval identity when the link is absent. Supplying both
refuses with `internal.unexpected_state` before any record read.

The payment producer keeps its inbox recovery binding as the link between
entry and record. Both MCP insertion paths forward stored security-profile
requirements and refuse a chain mismatch before opening the inbox directory.
Only standard toolset insertion permits a missing verified policy.
An unlinked payment entry is recoverable work: the producer
recovers it by its exact recovery identity and opens the record for that
nonce. It performs no orphan sweep before opening, and it keeps the entry whenever the open's
outcome is unresolved, so a retry recovers the same nonce and clocks. Entries
without a recovery binding, or bound under another identity, are never
adopted. Other bindings keep their list, reject, expiry and collection paths;
unbound entries remain subject to the shared orphan classifier. Before a
CLI or MCP producer returns a durable winner, it rereads the entry
under the inbox lock. The entry must be unique, live and unrejected, and its
kind, subject and signed clocks must match the record.
Classic approvals check the operation's retained envelope subject.
X402 approvals check the request subject, including `home_domain` for authenticated payments.
A mismatch refuses with `approval.entry_inconsistent` for MCP or `approval.attestation_invalid` for CLI.
Unattested work uses its signed waiting interval. Attested recovery uses the
authenticated consent's execution interval. A blob alone cannot extend waiting.
An optional captured caller interval adds a bound; every interval includes its
start and excludes its end. Payment's captured interval also keeps binding expiry
checks after authenticated consent. The check persists an observed waiting
binding expiry before it refuses, also for a record already expired, so a restart or clock
rollback keeps the refusal. CLI preparation takes the producer
lock in both ordinary and integrated admission. It shares MCP's guard, and
both surfaces preserve recovery-bound entries. Both starts and every durable
MCP adapter delegate winner validation and reconciliation to the shared network owner.
The inbox entry is work awaiting verification. It grants no consent authority.

Selected recovery bindings follow the identity check in
[Payment approval recovery](#payment-approval-recovery) before expiry persistence.

`approve --id` and both inbox challenge routes require a durable record for
protected value entries before presence starts. A missing record refuses with
`approval.not_found`. Prepare the operation again and approve its new nonce;
the unlinked entry retains its list, reject, expiry and collection paths.

`approve --id` completes an existing protected value record after its consent row
and inbox attestation persist. It releases the inbox before committing consent
under the window lock, then reports success. A queued row retains its exact
outbox reference, and this process commits consent while another process holds
the audit writer. Reporting does not wait for delivery. A failed commit returns
the store's refusal code and retains the attested entry. Repeating the command
authenticates that entry's receipt and completes missing consent with its
original timestamp and `recovered` provenance. It then returns
`approval.already_attested`. A revoked or consumed record, or one that does
not match the inbox entry, refuses with its approval code before presence and
before recovery, and writes nothing. An expired record of an envelope entry,
or of an intent entry not yet attested, also refuses with `approval.expired`
before presence and before recovery, and writes nothing. Integrated recovery of
an attested intent entry also refuses after waiting expiry when authenticated
consent is absent: its evidence reacquisition checks the record's interval.
Within that interval, recovery completes missing consent from the stored receipt.
Authenticated consent supplies the execution interval for later reuse.
The consent recorder requires a nonterminal full operation
and no approval closure marker, even when the receipt predates waiting expiry.
After a revocation the command
refuses with `approval.revoked` and commits no consent. An already consented record
writes nothing on this path and skips re-verification of its inbox attestation.
After presence returns, the command rereads the durable record before writing
the consent row or attestation. A revocation during the ceremony therefore
returns `approval.revoked` without publishing consent. Standard testnet, clawback opt-ins,
and credential registration keep their consent paths without accessing durable
approval records.

`approve serve` installs a consent recording on the one decision context that
the loopback inbox and the signed-origin listener share. A protected payment,
claim, trustline or x402 approval reports its attestation only after that
recording commits consent to the record naming the nonce. A context without
one refuses such an approve before any row. The approve takes the shared
policy guard before the inbox store. After keyring and writer waits, it calls
the recording's read-only `check_revocation` before writing an attestation row.
Revoked records and durable read failures refuse even for unpublished kinds;
authenticated absence preserves the existing compatibility path.

An approve and a reject prepare the audit sink before their last checks.
The preparation completes the drain and rotation of the writer, or takes the
outbox lock and its admission. The checks of authorization, origin and
revocation run after it, so a passkey removed during that wait decides nothing.
A decision refused there drops the prepared sink, which writes and anchors no row.
After the attestation persists, the approve
releases its audit sink, the writer or the outbox, and verifies the stored proof under that
guard. It then releases the inbox store and the guard before the recording
completes consent. An approval store that another request holds during that
completion answers HTTP 503 `store_busy`, and a held window lock answers HTTP 503
with the status `unavailable`. The recording reads the record and commits
under the window lock alone and appends no audit row. For a published kind,
the publication handoff names the row: `queued` with its outbox reference
when the row went to the outbox, and `written` when it went to the log. An
unpublished kind records `written` for the approve that attested the entry
and `recovered` for a later completion. No consent path requests the window lock while it holds the inbox
store. A failed commit answers unavailable and keeps the attested entry. The
consent can complete from the stored receipt while its full
operation remains nonterminal and the approval has no closure marker. Recovery uses every later
route: a repeated approve, an approve that finds the entry attested by
another handle, an assertion retry whose challenge is consumed, and the
stored page. Each keeps its existing answer, and the page shows the blob only
after the commit. Compatibility consent without a record writes nothing durable.
Strict publication without a record refuses with `approval.not_found`.
Clawback opt-in entries never complete durable consent through the recording.
Standard value entries use its read-only origin probe before ordinary consent or stored-blob responses.

A strict protected consent also stores a publication handoff in its inbox
entry, in the replacement that stores the blob and receipt. Its HMAC under the
attestation key binds the profile, chain, nonce, kind, subject, signed clocks,
process identifier, attestation and receipt digests, and the successful sink
with any queued reference. Compatibility, standard and clawback opt-in consents
store none. The integrated completion takes the sink only from a verified
handoff and commits it as the record's delivery facts. Integrated admission
first proves the owner scope ready from stored state: no sibling profile names
its audit coordinates, every profile file reads, and the verified window holds
no live grant of an enforced kind without delivery facts. Reacquisition then
adopts only migration pins that a live grant's queued reference matches
exactly; any other pin refuses.

All HMAC consent kinds share one attestation transaction in the core.
It computes the selected layout, accepts the consent row, and dispatches the existing atomic inbox replacement.
Standard consent keeps its captured clock and ordinary direct writer behavior.
Protected consent checks wall and monotonic deadlines immediately before its row.
The caller must match the verified presence's complete pending snapshot before audit acquisition.
A changed kind, subject convention, process identifier, or signed lifetime refuses with `approval.presence_changed`.
Toolset-first consent keeps its row, grant callback, and best-effort removal sequence.

The CLI confirmation and existing-record `approve --id` routes select integrated
publication through the same kind capability as consumption. All four kind
capabilities are enabled: payment, claim, trustline, and x402 payment.
Enabled confirmations reserve before inserting or showing a
request; existing-record approval reacquires through the keyed outbox before
presence. Strict consent carries its reservation into a queued append.
Verification uses the held policy admission, then releases writer, inbox, and
admission before committing the authenticated delivery. Recovery preserves the
original sink and receipt time. A missing handoff refuses instead of supplying
direct provenance. The compatibility recovery described above still uses
`recovered` provenance.

CLI publication delegates admitted verification to the network completion owner.
Canonical intents verify under the caller's held admission; envelope subjects keep their envelope verifier.
The explicit non-admitted network entry continues to refuse intent subjects.
The completion carries the original receipt time and authenticated sink into the existing window commit.
Both completion builders share the handoff subject check and row selection.
Witnessed completion preserves the payload's challenge subject and replaces its row claim with the authenticated sink.

CLI and MCP consumers share network delivery classification, core delivery verification, and the fresh evidence-time check.
Their adapters keep audit acquisition, readiness ordering, and surface-specific error rendering.
An ended delivery classification still checks evidence and grants no renewed authority.
The crate-private decision-time helper is available in both builds and rereads the authenticated evidence floor on every matching enforced approval.
Without a matching enforced record it returns the supplied time.
Missing ownership with no evidence slots means a zero floor; orphan slots and unreadable evidence refuse.
Delivery verification still requires an evidence owner.

Both inbox listeners select publication through the same capability. An
enabled inbox consent reserves before its challenge and again before its row,
uses the strict direct attester, and every response that shows its
attestation first commits the handoff verified under policy admission.
Before the handoff of an uncommitted consent, the listener reacquires the
reservation and checks the inventory, and a failure refuses and commits no
consent.

Both CLI starts and the six MCP producers release the audit writer and window
transaction before opening or waiting for the inbox. They hold the shared producer
guard through selection and cleanup, then release it before browser work or return.
Published admission keeps record and evidence reservation before new inbox insertion.

The six MCP producers select publication through the same capability. An
enabled producer reserves the committed record's slot before it stores the
inbox entry or returns an approval block. A retry validates its winner before
reacquiring that slot. Revoked, consumed, expired and ended-link records refuse before evidence
effects. Reservation rereads authenticated state and repeats these checks.
The audited open borrows the held value audit writer. The entry is
stored after that writer is released, and a conflicting open answers with the
winner's entry after validation. The payment producer binds a fresh entry
only after reservation. A retained entry keeps its existing binding.

Consent retains the attestation, receipt and signed process identifier for
reconstruction. The record supplies the signed nonce, kind, subject and
lifetime; the authenticated file supplies the profile and chain.
Reconstruction selects the layout from the record's subject kind: version 5
for envelope text and version 6 for an intent digest. Pruning
releases the payload when the operation becomes terminal or execution expires.
Disposition, clocks and receipt digest remain. A record leaves after both
windows end and seven days pass. The closed-record cap is 256, with the oldest
eligible record removed first. A record inside either window remains
protected. New records refuse at the operation store's file threshold with
`operation.capacity`, detail `file_size`.

Reset checks operations first, then refuses pending approvals inside their
waiting windows with `reset.approvals_pending`. Every other approval survives
reset unchanged. Status uses authenticated inspection and writes nothing.

### Operator authorization logs

Each reported primary authorization refusal emits one warn-level entry with `path`,
`precondition`, and message `protected authorization refused`. `precondition`
uses stable snake-case labels from `CheckedPrecondition`. The labels identify
failed checks, not separate public wire codes. The public code remains
`network.protected_authorization_refused`. Context entry refusal instead logs
`mainnet write context refused`. The MCP identity mapper of the authenticated
x402 tool does not log that refusal again. A failed cleanup after a refused
Message consumption emits `protected authorization cleanup failed`. It is separate
from the primary refusal. Every other identity failure of the authenticated tool
logs one warn-level `x402_authenticated_payment: mainnet identity gate aborted before payment`
entry with `error_code`. On protected testnet, the text omits `mainnet`. A failed SEP-10 exchange also logs
`x402-identity: SEP-10 auth failed` with the web-auth authority and home domain.
Message authorization refusals log the `path` `resolve_message_sign`,
`consume_message_sign`, or
`complete_ephemeral_auth_authorized`. Their message-specific preconditions are
`message_use_mismatch` and `message_client_account`. Message consumption also
refuses an unequal claim-store path with `store_mismatch`. Profile, chain and
store admission refusals log one primary warning and no cleanup warning.
UnknownAuthorization likewise skips cleanup; cleanup-eligible errors can add a
separate cleanup-failure warning. A reused approval
nonce logs `approval_nonce_reused`. A failed invalidation after a payment or
release refusal logs `authorization cleanup refused; primary failure retained`
with the path, the precondition, the invalidation stage, a `settled` flag, and
the error code. The tool still returns its primary refusal.

`STELLAR_AGENT_LOG` takes precedence over `RUST_LOG`, and an empty value of
either counts as unset. The default level is `info`, and output goes to stderr.
Report refusal to the operator without switching networks. A retry needs fresh
preparation and approval. Unknown submission outcomes require reconciliation
instead.

The checked-chain `FloorSource::checked_floor`, `CheckedFloor::for_mint`, restriction binding and `invalidate_unconsumed` checks are available in both builds.
Classic resolution, pending authority, atomic canonical begin and header assembly support checked protected Testnet in both builds, and so do Soroban intent resolution, intent consumption, submission derivation, payload release and the preimage check. The Soroban intent resolver reads the endpoint identity, the payer account and, under a floor rule, the payer's `FloorSource` on the checked chain, and evaluates the policy under the checked chain. Mainnet context construction still requires `mainnet-write`. Message resolution, consumption, receipt validation and authorized SEP-10 completion support the same checked chains.
Canonical rebuilds use one checked context for profile, chain passphrase and policy scope.
See [canonical MCP commit](#approval-records) for source reads, fees and finalization.
Before writing, begin compares the digest of the supplied unsigned envelope text with pending authority.
Authenticated intent inspection and oracle evidence are available in both builds but grant no signing authority alone.
Toolset commits apply balance floors from the routed commit, its preparation and `stellar_toolset_invoke`, using the same account observation.
See [CheckedFloor binding](#checkedfloor-binding) for combining evaluations.
For a restricted request, supply both the grant binding and its original expiry; for an unrestricted request, omit both.
Supplying only one refuses with `account.unread` before persisting a reservation or grant, even when no balance floor applies.
Grant binding compares profile, actual chain and protection requirements before endpoint access.
It compares the exact destination, canonical asset and decoded amount before expiry.
Requirements are admission scope and do not change grant fact-digest bytes.
Binding borrows the live grant; its ownership stays with the request, pending resolution, authorization and submission scope.
The submit workflow detaches the restriction before the consumption and drops it when it returns, after the awaited outcome report, or when its future is dropped.
A standard Testnet toolset commit keeps the restriction in its own scope through the awaited submission instead.
Either way, a restricted approval's owed consumption completes after the drop, and grant and installation writers stay refused until then.
The original grant end caps authorization lifetime and the canonical deadline; retrying never renews it.
Native SAC reservations use the context's actual passphrase and reject negative native amounts with `policy.accounting_invalid`.
Invalidation releases only an open, unexpired, unclaimed record's own holds and native reservation.
An exposed record, or one that links a live operation, keeps its native reservation.
Claimed obligations remain retained, and refused-message cleanup preserves the primary refusal.
The inherited `store_mismatch` label retains the generic authorization-refusal wire code.

### Injected views fail closed when absent

Several criteria need state the core crate cannot fetch itself (account reserves, identity, counterparty cache, SEP-10/SEP-45 sessions, quorum). The optional views on `EvalContext` are `AccountReservesView`, `AccountIdentityView`, `CounterpartyCacheView`, `Sep10SessionView`, `Sep45SessionView`, and `QuorumView`. They keep core independent of the network and smart-account crates. `stellar-agent-network::policy_view` provides the account adapters used by CLI and MCP handlers, and `network::counterparty` provides the cache snapshot. Shipped dispatch paths populate no session or quorum views, so criteria requiring them refuse. Because the wallet keeps no login session, `refuse_unmeetable_criteria` refuses the two session criteria in `profile sign-policy`, signed `profile policy add-counterparty`, `profile enable-protections`, `profile policy-check` without `--origin`, and `approve credential enroll --origin-from`. `cli-launch` runs `profile policy-check --origin` on the installed policy, so that form accepts them. The loader still accepts them, so an installed signed policy keeps its other rules and its approval address. When a configured criterion's required view is `None`, the criterion returns `Err(PolicyError::CriterionEvaluationFailed)` rather than silently passing: `minimum_reserve` with no `account_view`, `sep10_session_active` with no session view, and `home_domain_resolved` with no counterparty cache all fail closed. `minimum_reserve` denies a call whose value it cannot size with `policy.deny.unsizable_value_effect` before it reads the account view. `AccountIdentityView` is deliberately a separate trait with no default methods so a missing `home_domain` cannot become a silent allow.

`balance_floor` reads its account through the same `account_view`. An `ObservedAccount`, constructed immediately after a live account read, supplies its ledger and time; a `FloorInput` supplies effective native reservations. Missing or future-dated facts refuse with `account.unread`; an observation older than 120,000 ms refuses with `account.stale`. Native aliases and the network's native asset contract share checked debit and fee arithmetic with `minimum_reserve`. The floor is absolute; protocol reserve plus margin remains an independent criterion.

<a id="checkedfloor-binding"></a>

`CheckedFloor` binds the greatest balance minimum selected by policy to the source account observation, chain, profile, policy, signer, action and native amounts.
Combining evaluations requires an MCP payment restriction matching the profile, chain, grant fact digest and original expiry.
Each evaluation must select its first matching rule, finish all required checks, and return `Allow` or `RequireApproval`.
A single-policy evaluation accepts no restriction facts, even when no floor applies.
The proof retains the restriction's scope, digest and original expiry.
Before minting, admission rechecks the bindings, expiry and observation age against authenticated state while holding the exclusive lock for that state keyring entry.
An operation takes its audit-writer lock first; the floor check of the locked mint adds no lock or RPC request.
Approval cannot bypass it; a refusal of the locked mint writes no successor state or operation audit entry.

#### Confirmed source account

A witness bound to a classic envelope or a contract payment keeps the source account and trustline that both endpoints reported.
The witness of a pool creation keeps neither.
The resolver reads the source again on the primary after that comparison.
It first checks that the witness belongs to this transaction and to the signed oracle host.
A witness without the source account refuses with `WitnessRequired`.
`WitnessedSource::careful_account` then builds the account that every rule judges.
It takes the lower native balance and the higher of each reserve part: subentries, net sponsoring and selling liabilities.
It keeps a trustline only when both reads show it.
The routed evaluation, the outer toolset evaluation and `CheckedFloor` use this account.
`CheckedFloor` applies the function itself, so it does not depend on the account its caller evaluated.
A difference between the reads is no refusal of its own, because money can arrive between them.

An open debit releases at the lower of the primary's ledger and the witness's `oracle_ledger`.
`FloorSource` and the locked mint both use that ledger.
The check that an account read covers the readiness report keeps the primary's own ledger.

Three limits of this evidence remain:

- An operation below its witness threshold has no witness, so its balance limits rest on the primary alone.
- The x402 witness does not cover the payer's account, so the limits of x402 payments rest on the primary alone.
- A debit that the operator released with a time follows the primary's close time. The readiness check holds that time within 60 seconds of the host clock.

[Coverage requirements](../concepts.md#balance-floor-coverage) govern which balance observations can support a floor.
The reservation calculation counts each value or fee authorization once across policy epochs and applies release evidence before requiring amounts.
Unknown amounts on an unreleased obligation refuse the check.
A zero native Soroban debit is accepted only for a linked x402 intent paying a non-native asset.
Diagnostic totals omit unknown amounts but keep the authorization; those totals cannot establish that the balance floor passes.
Mint admission repeats the same calculation against the state it is about to commit.
Locked mint admission uses the same reducer against its authenticated successor.

`PolicyEngine::evaluate_provisional` defers `minimum_reserve` and `balance_floor`, applies every other criterion and marks the evaluation provisional. Strict evaluation before signing requires the observed facts. For matched classic floors on testnet and mainnet, `FloorSource::read_requesting` checks readiness, reads the operating account under the readiness deadline, and projects `floor_reserved_stroops` at that read.
The resolver's floor read also takes the [confirmed source account](#confirmed-source-account); the reads of the CLI and MCP surfaces precede the witness and take none.
The CLI `pay`, `claim`, `trustline`, and sponsored `accounts create` verbs evaluate on that source.
Standard testnet pay and claim include full, build-only, sign-only, and submit-only routes.
Full and build-only routes use the preparation tool name; sign-only and submit-only use the commit tool name.
Trustline floor reads include the requested trustline for reserve accounting.
The shared payment workflow calls `read_floor_source`; each evaluation instant follows its read.
MCP pay, claim, create-account, and trustline preparations and commits use observed floor facts too.
On standard profiles, direct commits select floors from their own rule. A floor on the preparation rule alone adds no floor readiness, account or history read.
Toolset payment preparation and commit also select the outer invocation descriptor and forward the selected source view to the strict outer evaluation on every chain.
On standard profiles that strict evaluation applies the outer floor and reserve that the carried provisional outer outcome deferred.
On protected profiles, direct commits consider both rules. On mainnet, the classic resolver reads and evaluates the source again before minting. Both mainnet x402 preparations read the enrolled payer before `dispatch_preparation` through `x402_payer_view`: a floor rule reads `FloorSource`, and a rule with `minimum_reserve` alone reads a bounded plain view. The x402 intent resolver reads `FloorSource` for the payer. `refuse_uncovered_floor` refuses a permitting strict decision whose deciding rule carries a floor with `account.unread` unless its view carries an observation and a projected reservation sum, which only a `FloorSource` on a marked file supplies. Classic resolution binds the routed first-rule floor and, for a restricted MCP payment, the outer first-rule floor into one `CheckedFloor`.
Both x402 intent consumers retain singleton first-rule binding.
The proof repeats the projection on the locked image with the request's amounts. The action refuses `account.floor_refused` when exposure committed after the read takes the balance below the floor.

### HOME_DOMAIN allowlist verification

`HOME_DOMAIN` matching in `counterparty_allowlist` requires the domain to be verified through the counterparty cache, not merely asserted. The destination's self-asserted on-chain `home_domain` must be resolved in the cache, AND the cached `stellar.toml`'s `ACCOUNTS` list must contain the account (`CounterpartyCacheView::is_account_listed`, default `false`, fail-closed). An absent or expired domain binding, or one that does not list the account, denies. See [counterparty cache operations](../cli-reference/stellar-ops.md#stellar-agent-counterparty) for population and recovery. The deny detail distinguishes an unverified domain (no live entry in the cache) from an unlisted account (resolved, but the account is absent from `ACCOUNTS`).

See [cache freshness and scheduling](../cli-reference/stellar-ops.md#stellar-agent-counterparty-warm-up-flags)
for the shipped TTL and refresh cadence.

### `minimum_reserve` is inapplicable to smart-account verbs

`account_view` is populated for classic-account tools (`stellar_pay`, `stellar_create_account`, `stellar_claim`, `stellar_trustline`) and the SEP-43 effects gate, whose acting account is a plain Stellar account with a classic `AccountEntry`. A toolset payment on every admitted chain shares that source view with its strict outer toolset evaluation. It is also populated for mainnet x402 payments, whose payer is the enrolled G account, under a rule with `minimum_reserve` or `balance_floor`. The smart-account verbs (MCP `stellar_dex_trade` / `stellar_defindex_vault_deposit` / `stellar_defindex_vault_withdraw`, and the corresponding CLI `trade` / `vault` commands) act through a deployed smart-account contract (C-strkey). A contract has no classic `AccountEntry`, so there is no reserve state to fetch and `account_view` stays `None` on these tools by design. A rule that configures `minimum_reserve` on one of them fails closed on every call via the criterion's own `CriterionEvaluationFailed` path. The same applies to `identity_view` on these tools: the DeFi counterparty (pool / router / vault) is a contract, so a configured identity-class criterion (`home_domain_resolved`) is equally unanswerable and fails closed. Operators should not configure `minimum_reserve` or identity-class criteria on rules matching the smart-account verbs.

### Fail-closed registry construction

The policy loader (`policy/v1/loader.rs`) is fail closed at parse time. An unknown criterion kind, a malformed criterion definition, an empty `match.tool` or `match.chain`, or any item the dispatcher cannot fully type returns `PolicyError::PolicyFileParseFailed`. The document does not load and the engine does not start with a partially-understood ruleset. Tool-registry construction is likewise fatal on duplicate registrations or an unknown engine variant, preventing a `destructive_hint = false` shadow of a destructive tool.

`profile reset-window-state` writes its `policy_window_state_reset` audit row,
with the wiped accrual, before it mints a key, advances the generation or
replaces the store. A reset whose row cannot be written does not happen.
A pin or enrolled owner requires consent on every network, including without
an enablement nonce. Authority comes from the pin first, then the enrolled key
when no pin exists. A nonce always requires a pin. Malformed or unreadable
authority refuses; only genuine ownerless state permits unsigned reset.
With an owner seed, the row records the selected owner's signature over the
profile, chain, store SHA-256, generation pair, bounded reason, request id and
the store's challenge. The store verifies that signature under its lock before
the row is written. Owner, pin and signature refusals write no row and change no
window state.
The successor stores one latest `reset_consent` record: `request_id`,
`statement_digest`, `owner_key_fingerprint` and `consumed_at_ms` from the store clock.
Each authorized reset replaces it; pruning preserves it.
A request id matching the latest record refuses.
Absent consent remains omitted and preserves existing serialization.
Reset preserves stored total-budget entries exactly and creates no epoch.
Ordinary accrual clears, and wiped-accrual reporting excludes preserved totals.
Operation, approval, authorization, intent and accounting barriers remain in force.
Terminal history and unreleased reservations survive. Both admissible floors
survive the reset, raised by the release bounds of the records it drops.
The [CLI reference](../cli-reference/profile-and-governance.md#profile-reset-window-state-name---reason-reason)
describes the row, the refusals and the failure windows.

## MPP sponsored authorization

The testnet MPP path adds a one-shot authorization lifecycle on top of the
existing value policy, approval, signer, and audit substrates. The complete
module map and state graph live in [MPP internals](mpp.md).

The versioned authorization fingerprint length-prefixes profile, network
passphrase digest, payer, normalized request-context digest, exact challenge
digest, method, intent, sponsored mode, amount, token, recipient, and expiry.
Replay identity separately hashes the payer, request-context digest, and exact
challenge digest with the `stellar-agent-mpp-challenge:v1\0` domain. Effective
expiry does not affect identity. The store reuses a live unclaimed match and
retains consumed matches as replay markers.
The MPP approval additionally binds the prepared-artifact hash and every
operator-visible term. Attestation expiry is capped by both five minutes and the
challenge lifetime.

The per-profile state file is authenticated by a dedicated keyring HMAC key and
serialized under a sibling-file cross-process lock. Reads reject symlinks,
non-regular/oversized files, invalid HMAC, invalid records, reconstructed-XDR
mismatch, and duplicate authorization IDs, fingerprints, or approval nonces.
Writes use a bounded temporary regular file,
flush, atomic rename, and parent sync. Credentials, raw receipts, and exact
transaction hashes are never persisted.

The MPP committed and intent counters sit beside the HMAC key in the keyring.
The state lock covers preparation through commit. Its pathname is checked
against the held regular file at acquisition, before atomic replacement, and
immediately before each counter write. Unix compares device and inode.
Windows denies delete sharing for the held handle and checks pathname metadata
and creation time through an opened path. Missing or changed identity refuses.

Counter writes compare trusted values under that verified lock. Reservation
requires both counters to hold the prepared values and strictly exceeds each
valid one. Commit re-reads both counters, requires its exact expected committed
value and reserved intent, and verifies the authenticated publication. One
guarded setter performs every counter write and checks lock identity again
after the keyring write; a changed path refuses the update as not confirmed and
is logged at warn level. Equal competing targets refuse. Outside the limit
below, a losing writer preserves the winning snapshot and counters.
Failures before publication in ordinary mutations preserve acknowledged records
and reserve their generation permanently. Reads reject snapshots below the
committed high-water mark before record lookup. Reads complete higher snapshots only with an exact
matching intent through the same guarded commit checks. A missing file is
empty only at committed generation zero.

On Unix, the current limit is three windows after the final lock identity
check. Each requires an actor with write access to the state directory who
replaces the lock path with timing inside the window. Windows denies deletion
and renaming while the lock handle lives, so none of the windows exists there.

- Between the check before a counter write and the keyring write, a stale
  writer can lower a counter or overwrite a newer one. A restored older snapshot
  then passes reads, and the replay records written after it are lost.
- Between the check before the atomic replacement and the rename, a stale
  writer's snapshot can overwrite a newer committed one. Reads refuse it as
  rolled back, a reset carries it with the stale flag, and the newer writer's
  replay records are lost.
- Between the check before a state-key rotation, in a discarding reset or in
  the key mint on first open, and the rotation, a stale writer can replace the
  key. The newer writer's snapshot survives as bytes but no longer
  authenticates. Every open refuses, only a discarding reset recovers, and the
  newer writer's replay records are lost.

When both anchors are proven absent (`NoEntry`), a verified version 1 file is
adopted once under the lock, with a mandatory `mpp_state_adopted` row. It becomes
version 2 at generation one with its records intact. An adoption interrupted
at intent one before publication resumes at generation two. If that attempt
stops before publication, opening refuses because intent two cannot be told
apart from anchor removal. Move the state file out of the MPP state directory
and run the reset to discard. A version 2 file whose generation equals the
intent under an absent committed counter completes its publication on open. Any other absent counter on that format, or any other
intent beside a version 1 file, refuses. Keyring access errors cannot authorize
adoption.

`profile reset-mpp-state` recovers refused state.
[MPP internals](mpp.md#durable-state) states what the reset reads, carries, and
discards, and the recovery after a partial reset.

Profile handles check their cached key against the keyring on reads and
mutations.

Prune retains the largest expiry removed as `pruned_through`. Without an
identity match, a challenge expiring at or below that watermark refuses with
`mpp.challenge_expired`. Admission requires an `expires` within the challenge
lifetime cap of the prepare and never defaults or clips it, so a challenge's
expiry is fixed and a pruned challenge stays refused. Under a correct clock
admission already refuses an expired challenge, so on the prune route this
watermark covers a host clock that stepped back. A discarding reset and a
stale carry raise the watermark to the reset time plus that cap, which covers
every challenge whose record the reset lost. A repeated prepare of a challenge
whose unclaimed record expired returns
`mpp.challenge_expired`.

Keyring compromise is outside the rollback boundary; a filesystem-backed
keyring needs protection independent of the MPP state-file snapshots.

Commit claims durable state before policy accounting or key access. Policy usage
is recorded before signing and is never refunded from an absent receipt. The
signer handle loads the secret only at the actual sign call. Mandatory signed
re-simulation precedes the authorization audit delivery gate. Any ambiguous
post-claim path becomes `indeterminate` or `authorized_withheld` and cannot sign
again. The configured RPC therefore observes signed authorization and is part of
the trust boundary. A failure in the sponsored commit writes a withheld row whose
`failure_stage` names the side of the send. `pre_signing` is before the sign
call (`key_access_began = false`). `signing` runs from the sign call to just
before the send, and `resimulation` is at or after it. `resimulation` means the
signed entry reached, or may have reached, the configured RPC.

Mainnet refusal occurs at every public MPP adapter and again in the sponsored
library boundary before RPC, state creation, keyring access, or signing. MPP is
also absent from the toolset capability router.

## Smart-account auth digest

The auth digest binds a Soroban signing payload to the context-rule ids that govern it. The primitive is `compute_auth_digest` in `crates/stellar-agent-core/src/smart_account/auth_digest.rs`.

### Computation

```text
auth_digest = SHA-256( signature_payload || context_rule_ids_xdr )
```

`signature_payload` is the 32-byte SHA-256 of the entry's authorization preimage. The wallet signs every smart-account entry as `AddressV2`, whose preimage (`HashIdPreimageSorobanAuthorizationWithAddress`, envelope type 10) names the smart account. A signature for one account therefore does not verify for another account that holds the same key under the same rule ids. `context_rule_ids_xdr` is the XDR serialization of `AuthPayload::context_rule_ids`: an `ScVal::Vec(Some(ScVec([ScVal::U32(...)])))`. It contains a 4-byte `SCV_VEC` discriminant (`0x00000010`), a 4-byte `Some` marker (`0x00000001`), a 4-byte big-endian element count, then per element a 4-byte `SCV_U32` discriminant (`0x00000003`) and the 4-byte big-endian `u32` value. The result is the 32-byte `AuthDigest`, rendered as 64 lowercase hex chars by `Display`.

### Canonical rule-id encoding

Callers MUST produce `context_rule_ids_xdr` via `encode_context_rule_ids`, which emits exactly the bytes the on-chain contract hashes. Hand-assembling a length-prefixed `u32::to_be_bytes` sequence (or any other layout) computes a digest that passes `compute_auth_digest` off-chain but is rejected on-chain. The layout matches the OpenZeppelin `stellar-accounts` v0.7.2 `__check_auth` computation.

### Downgrade-attack closure and on-chain failure

Signing the digest rather than the raw `signature_payload` closes the rule-id downgrade attack by a malicious transaction sponsor. Because the rule ids are inside the hashed preimage, swapping them changes the digest and invalidates the signature. A signer that signs the raw payload, or that builds a non-canonical `context_rule_ids_xdr`, produces a signature the contract rejects during `__check_auth`. The failure is on-chain at submission, not at off-chain digest computation. The silent off-chain success that breaks on submit is exactly what this primitive exists to prevent. The function logs only input byte-lengths and the one-way output digest at debug level; the raw payload and rule-id XDR are never logged.

### Signed invocation tree

The digest covers the invocation tree inside `signature_payload`. Address credentials are not bound to a transaction, so whoever holds a signed entry can submit it in a transaction of its own until the signature expiration ledger. The rule ids do not narrow the tree either: under an OpenZeppelin `Default` rule, such as the bootstrap rule 0 the DeFi adapters sign under, `__check_auth` accepts any context. The tree the wallet signs therefore comes from the wallet, not from the RPC.

The wallet charges a recorded smart-account intent before its first signature.
A failed signed re-simulation or send leaves an existing charge in place.
After envelope signing, smart-account and timelock submission with
`SigningAdmission::Recorded` pass the recorder and the gate's exposure to the
shared submit layer. `SigningAdmission::NoValue` passes neither.
A send-by refusal then retains records with or without durable intent identity.
Failures during signed re-simulation return before that submission binding.
They retain an admitted charge but create no final-envelope submission receipt.
Those errors keep their existing diagnostics and may lack a transaction hash
or an operation state.

`submit_signed_invoke` (`crates/stellar-agent-smart-account/src/submit.rs`) requires the simulated root invocation of the wallet's entry to equal the caller's host function in contract, function name, and every argument. The sub-invocations under it must match the caller's `DeclaredSubInvocations`:

- `None`, the default: no sub-invocations. A wallet entrypoint authorizes its own frame, and the contracts it calls are authorized through invoker-contract auth without adding a node to the wallet's tree.
- `TokenTransfers`: each sub-invocation is a `transfer(from, to, amount)` on a declared token, `from` is the wallet, the recipient matches when the declaration sets one, and the amounts counted against each declared entry sum to at most its bound. The Soroswap adapter declares the input token with an open recipient (the router picks the pair) and the trade's input amount. A DeFindex deposit declares each vault asset with the vault as recipient and its desired amount.
- `Calls`: the sub-invocations equal declared calls in declared order, each used at most once. The multicall submit declares its encoded bundle calls and decomposes those same calls for valuation. The signed leaves form an ordered subset of the declaration.

Every accepted sub-invocation is a leaf. The wallet then signs its own root with the accepted subtree. Any other tree refuses with `simulation.divergence.auth_contexts` before a signing primitive runs; the message names the differing part or the index of the refused sub-invocation and the reason, never a value. The divergence check of the auth-entry builder then compares one fingerprint per node of the simulated tree (`node:` plus the SHA-256 of the node's function XDR and its child count) with one per node of the signed tree, as a second check behind those two.

Both submit paths validate the operational simulated ledger height against independent observations from the primary and secondary endpoints. Endpoint skew is at most two ledgers. Observations expire after ten seconds, and witness acquisition permits three pair attempts. The inclusive simulation range is `[lower.saturating_sub(2), higher.saturating_add(2)]`.
`LedgerWitnessCapability::acquire_for_profile` enforces mainnet build support, exact client-to-profile URL binding, and protected URL and provider attestation checks before any RPC request.
It probes both endpoints once through `prepare_signing_ledger_observation_for_requirements` under the profile's `ProtectionRequirements`, preserving the same height, skew, age, retry, and deadline rules.

An operational simulated ledger height below that range permits exactly one unsigned re-simulation on the same primary endpoint. Recovery acquires no replacement pair. An initial height above the range refuses immediately. A replacement outside either bound refuses with `simulation.divergence.ledger_skew` before signing or sending.

The replacement supplies the entire response, including authorization trees, credentials, nonces, resources and the reported prediction. Response checks run again, including cross-RPC comparison, decoded results, expected returns, tree binding and context counts. Timelock recovery also checks its schedule prediction and every credential.

Recovery consumes the same absolute pre-submit budget through `bound_pre_submit_stage`; expiry returns the deadline refusal. Later freshness checks can refresh both observations together. Signing checks endpoint identities, witness-derived signature expiry and the absolute deadline. The submit layer's endpoint identity probe and signer-set read end at that deadline or at `PRE_SEND_BUDGET` (30 s) from the first of them, whichever comes first, and a read the 30 s budget cuts refuses with `network.pre_send_timeout`.

Public smart-account signing entry points consume `CheckedSigningRules`, obtained through `SignersManager::check_signing_rules`. The proof binds the account, network and rule set after the verifier pin and status checks. Quorum collection passes that checked set to every group completion. `rules verify-pins` compares hashes without enforcing status. A pin is a `WasmHashPin`, the full 32-byte code hash, serialized as 64 lowercase hex characters; every pin comparison, including the resolved hash of an external reference, the migration repoint, the refresh and signer-add deduplication and the policy-removal match, compares all 32 bytes. The guarantee covers code identity within the rule and policy-set scope of the pin check; it inherits the integrity of the audit log the pins are read from. The `SaContextRuleCreatedV2` and `SaContextRulePinsUpdatedV2` rows carry full pins. An older `SaContextRuleCreated` or `SaContextRulePinsUpdated` row with hashes holds eight-byte prefixes: the reader returns it as an incomplete record, its canonical bytes and chain hash unchanged, and it can be the record only while the rule has no row with an account digest. An incomplete record refuses with `sa.wasm_pin_incomplete` before any signing primitive runs; no override flag applies and no byte is inferred from the chain or the allowlist.

`RuleAccount` (`crates/stellar-agent-core/src/audit_log/signer_set.rs`) derives the redacted account, the account digest and the chain ID from one full C-strkey and its network. The constructors of `SaContextRuleCreatedV2`, `SaContextRulePinsUpdatedV2` and `SaContextRuleDeleted` write a row from it, and the pin readers match rows on it. The caller's account, rule ID and passphrase decide the match; none of them is read from the log. `RowAccount::counts_for` (`reader.rs`) is the one match for selection, deletions and the scan. Selection walks past rows without a digest to the oldest file, because a row with the digest wins over all of them. The rules and their limits for rules of older releases are in [Account and network of a pin record](../cli-reference/smart-account.md#account-and-network-of-a-pin-record).

A pin or override row that the audit log refuses after a confirmed change returns `SaError::PinRecordWriteFailed` (`sa.pin_record_write_failed`) with the transaction hash. The writers attempt every row and return the first failure. An error the verb already returns takes precedence. No check reads this error, and a rule without a pin record still signs without a code comparison. An actor who can fill the disk, change the log's permissions or lock it can therefore leave a new rule unchecked when the caller ignores the error. A record that pins no policy beside a live policy refuses with `SaError::PolicyPinMissing` (`sa.policy_pin_missing`).

The timelock path signs `schedule`, `execute`, and `cancel` with the operator's classic key. `submit_timelock_invoke_described` (`crates/stellar-agent-smart-account/src/timelock_submit.rs`) validates every authorization entry before any auth or envelope signature. SourceAccount and signer Address credentials must name the wallet's exact invocation with no sub-invocations. Address credentials must name the operator's key, which also supplies the transaction source. The signing pass reconstructs every accepted invocation from the wallet's call.

A foreign root or any sub-invocation returns `simulation.divergence.auth_contexts`. In a simulation result, AddressV2 and AddressWithDelegates return `sa.auth_entry_construction_failed` at stage `credential_variant`. Use a simulation result containing SourceAccount or signer Address credentials. The wallet signs each Address entry as `AddressV2`, which binds the operator's account. The mandatory ledger witness supplies the expiry and first-signature freshness under the shared deadline.

The public `schedule_upgrade`, `execute`, and `cancel` operations preserve the refusal text in `sa.timelock_schedule_failed`, `sa.timelock_execute_failed`, and `sa.timelock_cancel_failed`, respectively. The mainnet, policy, total-budget epoch, intent, and ledger witness refusals retain their own codes. For `execute`, an unresolved submission also retains its own code.

## Redaction discipline

Audit and policy wire output never carry secrets or raw argument maps:

- The audit log records raw argument key names only (`arg_keys`); raw argument values are never logged at any level. Typed value events retain each leg's amount, asset, and redacted destination.
- Strkeys (`G`, `C`, `T`, `M`, `W`, `P`) in `decision_reason` are redacted to first-5-last-5 (for example `GABC...WXYZ`). Secret keys (`S`) and hash-x signers (`X`) become `[REDACTED]`.
- Transaction hashes are redacted to first-8-last-8.
- The `envelope_hash` is recorded unredacted because it is a SHA-256 digest with no user data.

The RPC client's error formatter and x402 text formatters use `quote_server_text` or `escape_server_text`; classic transaction-status JSON carries the endpoint's status string without either scrubber or fixed-shape validation. Values validated to a fixed shape (an LDH endpoint host, strkeys, the network, amounts) are printed as validated. The x402 identity gate quotes selected SEP-10 and stellar.toml errors at its boundary; the SEP-10 library and counterparty fetcher do not call these scrubbers. Classic Friendbot transport and JSON-parse errors use `redact_rpc_error` for URL stripping. The public [`escape_server_text` and `quote_server_text` contracts](../../crates/stellar-agent-network/src/redact.rs) define URL scrubbing, escaping, the body limit, and quote and cut-marker accounting. A SEP-10 answer with a non-2xx status reports the method and the status; its body is not read. See the [stellar.toml syntax-error contract](../protocols.md#x402-sep-10-counterparty-identity-gate) for position reporting and source-content redaction.

Smart-account audit constructors require their strkey and hash fields to be pre-redacted at the call site (first-5-last-5 for addresses, first-8-last-8 for hashes) before the entry is built; the constructors do not redact internally. `RuleAccount::new` is the exception: it takes the full strkey and keeps only its redacted form and its digest. Policy `DenyReason` strkey/contract-id fields are redacted to first-5-last-5 at the MCP boundary, and the `_commit` verifier collapses `Expired` / `NotFound` / `AlreadyAttested` into the single wire code `policy.approval_required` so the caller cannot distinguish those internal states.

## x402 owner approval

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

## Signer identity before key access

Protected signer checks apply on actual mainnet and protected Stellar Testnet in
both builds. Protected profiles refuse runtime environment-seed flags with
`validation.protected_secret_env_refused` before identity preflight, backend
initialization, or environment reads. A valid loaded pin and any required source
flags precede keyring initialization or device access. Runtime Ledger and keyring
CLI resolver stages read independent owner evidence and the identity record for
the persisted profile directory before opening a Ledger or reading the seed.
Public evidence reads are permitted; historical owner-entry buffers can contain
legacy secrets and are zeroized without rendering them. Record-key/pin and
expected-source/pin checks precede eager keyring seed access, and the derived
key is still checked afterward. The source passed to final signer construction
must match enrolled Agent or FeePayer evidence. These checks grant no write
authority. Protected-testnet operator binding is available in both builds.

Enrollment is an explicit operator ceremony. Signer enrollment derives and
persists one zeroizing environment snapshot. Repair validates the raw pin and
expected address before keyring initialization, classifies one stored identity
snapshot before seed access, and writes only a missing record after the seed
matches. Owner enrollment zeroizes historical existence-probe bytes, including
the owned string's spare capacity, on normal
and force paths. Enrollment does not establish an owner binding.

### Durable classic pair ownership

Checked mainnet mint acquires the window lock, reads all receipt claimants and authenticated owners, and persists the final unsigned envelope identity and source/sequence ownership with the authorization. Canonical begin uses the same mint. Receipt handoff takes locks in writer, window, receipt order and preserves ownership; exact-envelope replay is classified before approval and pair conflicts without rewriting the receipt. The MCP sequence floor remains advisory.

Policy-state format 23 stores the home domain of an authenticated x402 operation. A build that reads only format 22 refuses the file.

Policy-state format 22 stores signed and unsigned envelope digests, the final transaction max_time, durable owners, checked pair releases and detached recovery decisions. A release binds chain, source, sequence and tagged envelope identity with checked decision provenance. Operation recovery and detached recovery share one verified release construction that preserves authenticated time bounds. Conflicting authenticated time bounds across an authorization, its consumption, and window rows block both authorization-backed and row-only detached recovery, so no release is recorded and holds remain. It emits `Unsigned` when known, emits `LegacySigned` for legacy rows without an unsigned digest or pre-v22 authorizations without `pair_owned`, and upgrades already-consumed signed-keyed `WireRecord` rows. Unsigned identities take precedence. `LegacySigned` cannot release an unsigned-bearing record. Reset and compaction preserve these obligations and evidence independently of operation tombstones. A settled native release alone does not end retention of a claimed or exposed protected or ambiguous classic authorization; retention ends only after a matching checked outcome pair release is recorded. Pruning and reset backfill verified legacy decisions first and retain any row whose backfill fails. Older versions cannot carry the new fields; missing legacy bounds imply no finite expiry.

An unclaimed, unexposed Open authorization can relinquish its pair through validated unused cleanup. A signing claim survives authority expiry, invalidation and accounting expiry. Status can recover a claim without a receipt by recomputing the agreed signed envelope's unsigned identity, transaction hash, source, sequence and max_time, using the existing paired classifier. Checked post-expiry sequence evidence may release only the pair. Host-clock, authorization and send-by expiry alone never do. Projection replaces the receipt before acknowledging the durable subject decision, including subjects without operations.

Clear keeps the operation Cancelled and its history unchanged. Subsequent checked decisions record their commit and actual audit context without a fictitious state transition or retry permission. Cleared accounting rows retain their existing disposition; checked recovery neither charges nor releases them twice. Unknown exposure material remains retained while outcome or projection obligations remain.
