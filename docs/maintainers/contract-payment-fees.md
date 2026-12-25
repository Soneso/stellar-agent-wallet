# Contract transfer fee bounds

Policy versions 1 and 2 accept the optional root integer
`contract_transfer_max_fee_stroops` in `0..=4294967295`.
The owner signature covers a present value. Omission preserves the canonical
bytes of an older policy. Zero permits only a zero transaction fee.

Presets and mainnet enablement insert 1,000,000 stroops (0.1 XLM) when the
field is absent. Enablement and rotation preserve explicit values, including
zero. A rewritten body requires renewed owner signing.

The bound covers the full transaction fee: inclusion, resources, and any
restoration. The network determines the charged fee. The bound limits that fee;
it is not a tariff. There is no separate resource ceiling.
The loader refuses `soroban_resource_fee_cap` as an unknown criterion kind.

## Lookup and arithmetic API

`sep43_fee_check` in `crates/stellar-agent-mcp/src/tools/sep43_effects.rs` applies
`select_signed_classic_fee_cap` first to wallet-paid classic fees, including fees above `u32::MAX`.
When a transaction carries a resource fee, it applies `contract_transfer_fee_cap_for_requirements`
and `check_contract_transfer_fee_cap` to the full total.
The SEP-43 tools refuse protected profiles before this check, so only standard testnet reaches it.
The network SAC builder uses `contract_transfer_fee_cap_for_requirements` and the core validator's full-total check.

The network crate exports these functions from `fees` and its crate root:

```rust
pub fn contract_transfer_fee_cap(
    chain: Caip2,
    policy: Option<&VerifiedPolicy>,
) -> Result<ContractTransferFeeCap, WalletError>;

pub fn contract_transfer_fee_cap_for_requirements(
    requirements: ProtectionRequirements,
    policy: Option<&VerifiedPolicy>,
) -> Result<ContractTransferFeeCap, WalletError>;

pub fn check_contract_transfer_fee_cap(
    total_stroops: u64,
    cap: ContractTransferFeeCap,
) -> Result<(), WalletError>;

pub fn select_signed_classic_fee_cap(
    profile: &Profile,
    signed: Option<u32>,
) -> Result<Option<u32>, WalletError>;
```

`Caip2`, `ProtectionRequirements`, `Profile`, `VerifiedPolicy`, `WalletError`, and `ContractTransferFeeCap`
are core types. The cap has `stroops: u32` and `signed: bool`.
`contract_transfer_fee_cap_for_requirements` selects verified metadata when present.
Absence returns `validation.contract_transfer_fee_cap_required` on protected profiles,
and the 1,000,000 stroop default on standard testnet.
`contract_transfer_fee_cap` delegates using default protections for `chain`.
`select_signed_classic_fee_cap` requires a signed classic cap on protected profiles even when the profile sets one,
returning `validation.classic_fee_cap_required` when absent.
A profile's classic fee cap cannot supply contract transfer fee consent.

The checker widens the cap to u64. Equality passes; any greater total returns
`validation.contract_transfer_fee_exceeded`. It never narrows the candidate.
Its caller-supplied `signed` flag is descriptive and grants no authority.
The offline SAC validator continues to accept `ContractTransferFeeLimits`
through its existing API.

The CLI, MCP and toolset pay routes execute verified contract payments; W stays refused.
The policy metadata and arithmetic APIs grant no authority.
G/M payments retain their classic fee rules and do not require the new field.
Verified classic-asset SAC transfers describe payment value; their full fee
bound is separate from per-operation classic limits.

## Network SAC construction

`check_sac_payment` creates every `PreparedSacPayment`, the only source of the
bid, resource fee, total and cap that a pay route uses.
`build_sac_payment` builds a fresh payment from its terms.
`resequence_sac_payment` sets only the sequence and deadline of an approved one.
Exact C sign-payment grants can be attested, reopened, and leased.
G grants never cover C. M and C grants match only their complete address.
Contextual approval recovery uses the existing route-free key and captured
absolute interval. Repeated requests retain the original nonce and expiry.

`PendingApprovalView::sac_payment` builds consent and response display from
the retained envelope, contextual entry, canonical intent, and verified policy.
It checks their bindings and shows the full C, total, inclusion, resources,
effective total cap, and cap origin. Reopened entries require those bindings
afresh; stored display metadata supplies no fee authority.
Payment audit legs use `ValueLegRecord::from_payment_leg`, retaining a redacted
C and SHA-256 of the full destination. Generic conversion supplies no hash.

`WalletSubmissionRecorder::with_sac_payment` binds verified facts to the
submission's network, source, sequence, and hash before projecting C provenance.
Each callback receiving a transaction checks that binding, including
`pre_send_authorized`. `pre_send_bound` binds once before recording the send.
In each pre-send callback, a contract-fact mismatch ends an attached operation
attempt as `NotSent` with `validation.contract_payment_invalid` through the existing
attempt recorder. Its audit-writer requirement and failure recovery remain unchanged.
The existing recorder keeps uncertain sends reserved and refuses duplicate sends.
Authenticated recovery projects the same full C into receipts.
Window files carrying C provenance require version 19 and retain that floor.
Files with neither C provenance nor a committed C floor follow the existing
version selection and serialization.
Receipt JSON keeps its tolerant, unversioned format. C preservation applies to
the new receipt reader. Older receipt readers drop C display provenance to
`None` when reading or rewriting.

`sac_payment::prepare_sac_payment` builds one intent-derived SAC transfer from
an unmuxed payer to a C recipient. `SacPaymentBuildRequest` takes `requirements: ProtectionRequirements`
and refuses when `requirements.chain()` differs from `context.chain()`. It uses the supplied final sequence once
and constructs SourceAccount authorization locally for assembled envelopes.
The simulation envelope has no authorization entries, selecting recording mode.
The simulation authorization must independently match that exact entry.
The decoded allocation object contains no authorization to copy.
The validator checks its footprint and restoration indices. Preparation also
checks the absent instance's index in the read-write footprint.

An explicit fee is the inclusion bid. Automatic selection uses the Soroban
distribution; ProfileDefault uses the supplied default inclusion bid.
The resource allocation is the greater of the encoded resource fee and the
reported minimum. Both must fit u32. Checked addition forms the total.
The current policy cap and the intent's total bound both apply.
Preparation and rebuild check footprint and restoration before the total cap
through the same core validator.

Preparation requires the Stellar Asset executable in a live derived SAC instance.
An empty read does not identify its deployment history.
Successful simulation must index an absent instance
for restoration in the same transaction. No separate restore or deployment runs.
A failed simulation after an empty read returns the combined unavailable-instance
reason and validated asset text. Transport errors retain their network code.

The checker requires one void result and refuses every restore preamble.
Each encoded XDR value has a 64 KiB bound and depth limit of 64.
The retained-data adapter runs the core footprint, restoration and fee validator
without sorting or repairing keys or indices.
Restoration indices must be strictly increasing and in bounds before an
unsupported archived key can be reported.
Identified unsupported archived keys carry their canonical XDR SHA-256 digest.

The C nonce subject binds canonical intent bytes and envelope text under
`stellar-agent:sac-payment:nonce:v1`, with a NUL terminator and big-endian u64 lengths.
Absent and explicit zero inclusion bids remain distinct.
Rebuild checks independent caller terms, uses the presented envelope's fee and
data, and requires canonical envelope equality. It performs no simulation.
Classic subjects, durable subjects and mainnet canonical commits retain their
existing formats. An ordinary nonce always names the bid of its envelope.

## Reporting

Spending summaries and `profile policy-check` include `contract_transfer_fee_cap`:

| Member | Meaning |
|---|---|
| `configured_stroops` | Root value, or `null` when absent. |
| `effective_stroops` | Verified cap or testnet fallback, or `null` when no bound is established. |
| `status` | `verified`, `requires_signature`, `testnet_default`, `required`, or `unavailable`. |

Unsigned policy-check input reports a declared cap as `requires_signature`,
even when it contains a signature table. Mainnet inspection derives authority
from a verified load. An invalid signature produces no spending summary.
A failed freshness check labels the readable signed body's report `unavailable`.
An uncapped body reports `required` with no effective cap on protected profiles on either chain.
Unprotected testnet reports `testnet_default` with 1,000,000 stroops.

## Supplied fee measurements

These supplied measurements ran on 2026-11-12 on testnet protocol 30,
ledgers 5698460 through 5698955. They are not independently reproduced here.
Each cell with three values follows the three ledgers in that row.
All fee columns are stroops; all twelve transactions succeeded.

| Recipient balance | Ledgers | Resource allocation | Inclusion bids | Submitted totals | Charged fee | Instructions / read bytes / write bytes |
|---|---|---:|---|---|---:|---|
| Native, existing | 5698461 / 5698708 / 5698952 | 11,085 | 100 / 200 / 100 | 11,185 / 11,285 / 11,185 | 6,276 | 264269 / 144 / 368 |
| Native, missing | 5698462 / 5698709 / 5698953 | 119,874 | 100 / 200 / 100 | 119,974 / 120,074 / 119,974 | 100,874 | 242286 / 144 / 368 |
| Issued FEEP, existing | 5698463 / 5698710 / 5698954 | 11,328 | 100 / 200 / 100 | 11,428 / 11,528 / 11,428 | 6,499 | 290537 / 116 / 340 |
| Issued FEEP, missing | 5698464 / 5698711 / 5698955 | 121,022 | 100 / 200 / 100 | 121,122 / 121,222 / 121,122 | 102,002 | 289380 / 260 / 340 |

Setup used a funded G source, one SourceAccount authorization, deployed native
and issued asset contracts, and contract recipients with checked balance states.
The measurement tool submitted the returned allocation and authorization.
Charged inclusion was 100 stroops in every run.

Configuration snapshots span ledgers 5698460 through 5698951. Instruction fees
were 3 per 10,000 instructions. Disk reads cost 781 per entry and 223 per KB;
writes cost 1,250 per entry and 437 per KB.
Bandwidth, history, and event rates were 203, 2,029, and 2,500 per KB.
KB means 1,024 bytes. The persistent rent denominator was 1,215, minimum
persistent TTL was 120,960, and derived rent rate was 1,000 per KB.

A new 224-byte balance computes to 93,334 rent plus 1,271 TTL-write stroops
under those testnet settings. The supplied mainnet configuration computes
374,605 stroops for that rent and TTL write.
Applying the measured allocation ratio, 121,022 / 94,605, gives roughly
480,000 stroops on mainnet. Twice that, rounded upward to one significant
digit, motivates the 1,000,000 default.
These are configuration-dependent computations, not measured mainnet fees.

Restoration was not measured. The supplied estimate of roughly 95,000 through
101,000 stroops describes those testnet conditions only.
The protocol references supplied for rent calculations are
`soroban-env-host-30.0.0/src/fees.rs:290`, `:397`, and `storage_types.rs:8`.
The supplied restoration reference is `e2e_invoke.rs:889` in that version.
These references are not a claim of local source verification.
The offline validator requires a same-transaction restoration index for a
read-write SAC instance and refuses memos on contract invocations, as described
in [security internals](security-internals.md).
