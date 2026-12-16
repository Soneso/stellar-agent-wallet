//! Read-only, redacted snapshot views over [`PendingApproval`] entries.
//!
//! [`PendingApprovalStore::snapshot`](super::store::PendingApprovalStore::snapshot)
//! is the only way to enumerate the store's contents from outside this crate;
//! `entries` stays private on the store itself. Every field exposed here is
//! either public on-chain data or already redacted, matching the CLI
//! `approve --id <nonce> --profile <name>` wallet-controlled summary. The CLI and
//! resident approval-inbox servers share this non-secret rendering.

use serde::Serialize;

use crate::envelope_decode::{
    ClassicMemo, ClassicOperation, ClassicSummary, ClassicTransactionKind,
};

use super::attest::{ClassicEntry, classic_summary_for_entry};
use super::rule_proposal::ContextRuleProposalSnapshot;
use super::store::{ApprovalKind, PendingApproval, redact_g_strkey, redact_tx_hash};

/// Read-only, non-secret view of a single pending approval entry.
///
/// Never carries raw secret material: `SignWithPasskey` / `RegisterPasskey`
/// byte fields (`auth_digest`, `credential_id`, `csrf_token`, `user_handle`)
/// and the `attestation_blob_b64` contents never appear here: only the same
/// redacted / summary fields the CLI `approve --id <nonce> --profile <name>` prompt renders.
///
/// `Serialize` renders every field as JSON with no additional redaction: the
/// fields on this type are already the non-secret, wallet-controlled summary
/// (the same discipline as [`super::attestation`]'s digest-only surfaces), so
/// this is the direct wire shape for `approve list` and any future
/// approval-inbox surface.
#[derive(Debug, Clone, PartialEq, Serialize)]
#[non_exhaustive]
pub struct PendingApprovalView {
    /// Wallet-issued approval identifier
    /// (see [`PendingApproval::approval_nonce`]).
    pub approval_nonce: String,

    /// [`ApprovalKind::kind_name`] discriminator string.
    pub kind_name: &'static str,

    /// Unix epoch timestamp (milliseconds) when this entry was created, or
    /// for an [`ApprovalKind::Rejected`] tombstone, when it was rejected.
    pub created_at_unix_ms: u64,

    /// Unix epoch timestamp (milliseconds) when this entry expires.
    pub expires_at_unix_ms: u64,

    /// Rule-provided explanation for requiring operator approval.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,

    /// `true` if `expires_at_unix_ms <= now_unix_ms` at snapshot time.
    pub expired: bool,

    /// `true` if the entry already carries a recorded operator consent: an
    /// HMAC attestation (`X402Payment` / `PaymentSimulated` / `ClaimSimulated` /
    /// `TrustlineSimulated` / `TrustlineClawbackOptIn` / `RuleProposalSimulated` /
    /// `MppChargeSimulated`) or a WebAuthn result (`SignWithPasskey` /
    /// `RegisterPasskey`).
    ///
    /// Always `false` for `ToolsetFirstInvokeGate` (approval consumes the
    /// entry immediately, so an entry of this kind in a snapshot is by
    /// definition not yet approved), for `Rejected` (a rejection, not an
    /// attestation), and for `Consumed` (a consumed entry no longer holds
    /// consent).
    pub attested: bool,

    /// Kind-specific, non-secret summary fields.
    pub summary: ApprovalSummaryView,

    /// Contract fee consent checked against the supplied intent and verified policy.
    /// Absent from ordinary snapshots; consumers supply those bindings afresh.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sac_fee_consent: Option<SacFeeConsentView>,
}

/// Display facts derived from a bound intent and verified policy metadata.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct SacFeeConsentView {
    /// Effective total bound, including resources and restoration.
    #[serde(with = "crate::wire_stroops::u32")]
    pub total_cap_stroops: u32,
    /// `signed_policy` or `testnet_default`, derived without a caller-supplied flag.
    pub origin: &'static str,
}

/// Kind-specific summary fields rendered for [`PendingApprovalView::summary`].
///
/// Mirrors the wallet-controlled rendering in the CLI `approve --id <nonce> --profile <name>` prompt:
/// every field here is either public on-chain data or already redacted.
///
/// Serialises as a JSON object tagged with a `"kind"` discriminator
/// (`"payment"`, `"trustline"`, `"claim"`, `"inconsistent"`, `"sign_with_passkey"`,
/// `"register_passkey"`, `"toolset_first_invoke_gate"`, `"trustline_clawback_opt_in"`,
/// `"rule_proposal"`, `"rejected"`), the same tagging convention as
/// `stellar_agent_stablecoin::preview::GateDecisionView`.
///
/// Every value-denominated field (`amount_stroops`, `fee_stroops`,
/// `limit_stroops`, `amount_min_stroops`, `amount_max_stroops`) is encoded as a decimal
/// string via [`crate::wire_stroops`]: a JSON number backed by `f64` cannot
/// represent an `i64`/`u32` stroop amount exactly once it exceeds `2^53`.
/// `seq_num` and rule id lists are counts/ids, not value-denominated, and
/// stay plain JSON numbers. Rust fields keep their native integer types, and
/// only the serialized JSON encoding uses decimal strings.
#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
#[non_exhaustive]
pub enum ApprovalSummaryView {
    /// An x402 payment intent and its authenticated domain.
    ///
    /// The payee, the amount and the token contract are decoded from the
    /// stored invocation, and all three are absent when that invocation is
    /// not one `transfer(from, to, amount)` call.
    X402Payment {
        /// Payee address.
        payee: Option<String>,
        /// Decimal token amount.
        amount: Option<String>,
        /// Token contract address.
        asset: Option<String>,
        /// Authenticated home domain.
        home_domain: Option<String>,
    },

    /// [`ApprovalKind::PaymentSimulated`] summary, decoded from the envelope.
    ///
    /// Covers payments, path payments, account creation and contract
    /// payments; for an account creation `to` is the new account,
    /// `amount_stroops` its starting balance and `asset` is `"XLM"`.
    Payment {
        /// Effective source G-strkey.
        source: String,
        /// Destination as the envelope names it: a G-strkey, an M-strkey
        /// for a muxed destination, or the C recipient of a contract payment.
        to: String,
        /// The G base account of a muxed `to`, shown on its own row so the
        /// owner sees which account receives the funds. Absent for a G or C `to`.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        to_base: Option<String>,
        /// Amount the source pays in stroops, decimal-string encoded on the
        /// wire (see [`stellar_agent_core::wire_stroops`](crate::wire_stroops)).
        /// For a path payment, the most it pays.
        #[serde(with = "crate::wire_stroops::i64")]
        amount_stroops: i64,
        /// Asset the source pays (`"XLM"` or `"<code>:<issuer>"`).
        asset: String,
        /// For a path payment, the asset the destination receives.
        #[serde(skip_serializing_if = "Option::is_none")]
        dest_asset: Option<String>,
        /// For a path payment, the amount the destination receives (at least
        /// this much for a strict send), decimal-string encoded.
        #[serde(
            with = "crate::wire_stroops::i64_opt",
            skip_serializing_if = "Option::is_none"
        )]
        dest_amount_stroops: Option<i64>,
        /// The signed memo with its type preserved.
        memo: ClassicMemo,
        /// Transaction fee in stroops, decimal-string encoded.
        #[serde(with = "crate::wire_stroops::u32")]
        fee_stroops: u32,
        /// Transaction sequence number.
        seq_num: i64,
        /// For a contract payment, the part of `fee_stroops` that bids for
        /// inclusion, decimal-string encoded.
        #[serde(
            serialize_with = "crate::wire_stroops::u32_opt::serialize",
            skip_serializing_if = "Option::is_none"
        )]
        inclusion_fee_stroops: Option<u32>,
        /// For a contract payment, the Soroban resource part of
        /// `fee_stroops`, including any restoration charge.
        #[serde(
            serialize_with = "crate::wire_stroops::u32_opt::serialize",
            skip_serializing_if = "Option::is_none"
        )]
        resource_fee_stroops: Option<u32>,
    },

    /// [`ApprovalKind::TrustlineSimulated`] summary, decoded from the
    /// envelope.
    Trustline {
        /// Trustline holder: the effective source G-strkey.
        holder: String,
        /// Asset code.
        asset_code: String,
        /// Full issuer G-strkey the operator consents to trust.
        asset_issuer: String,
        /// Exact limit in stroops; `None` means unlimited.
        #[serde(with = "crate::wire_stroops::i64_opt")]
        limit_stroops: Option<i64>,
        /// Transaction fee in stroops.
        #[serde(with = "crate::wire_stroops::u32")]
        fee_stroops: u32,
        /// Transaction sequence number.
        seq_num: i64,
        /// The signed memo and its type.
        memo: ClassicMemo,
    },

    /// [`ApprovalKind::ClaimSimulated`] summary, decoded from the envelope.
    ///
    /// The envelope names the balance by id only; the balance's asset and
    /// amount are ledger state the signed transaction does not carry.
    Claim {
        /// `B...` strkey rendering of the balance id.
        balance_id_strkey: String,
        /// Claiming account: the effective source G-strkey.
        source: String,
        /// Transaction fee in stroops, decimal-string encoded.
        #[serde(with = "crate::wire_stroops::u32")]
        fee_stroops: u32,
        /// Transaction sequence number.
        seq_num: i64,
        /// The signed memo and its type.
        memo: ClassicMemo,
    },

    /// An entry whose digest, envelope, context or recorded terms fail
    /// verification.
    /// It cannot be approved; it can be rejected.
    Inconsistent {
        /// `kind_name()` of the entry.
        original_kind_name: String,
        /// Why the entry cannot be shown or approved.
        reason: String,
    },

    /// [`ApprovalKind::SignWithPasskey`] summary fields.
    SignWithPasskey {
        /// First-5-last-5 redacted smart-account C-strkey.
        smart_account_redacted: String,
        /// OZ context rule IDs being satisfied.
        rule_ids: Vec<u32>,
        /// WebAuthn Relying Party identifier.
        rp_id: String,
    },

    /// [`ApprovalKind::RegisterPasskey`] summary fields.
    RegisterPasskey {
        /// First-5-last-5 redacted smart-account C-strkey.
        smart_account_redacted: String,
        /// OZ context rule IDs being registered.
        rule_ids: Vec<u32>,
        /// WebAuthn Relying Party identifier.
        rp_id: String,
    },

    /// [`ApprovalKind::ToolsetFirstInvokeGate`] summary fields.
    ToolsetFirstInvokeGate {
        /// Toolset name requesting the capability.
        toolset_name: String,
        /// Package version requesting consent.
        package_version: String,
        /// First 12 hex characters of the package SHA-256.
        package_shasum_short: String,
        /// Random identity of this installation.
        install_id: String,
        /// Signing-adjacent capability token requested.
        capability: String,
        /// Complete destination from the validated stored terms: a G, M, or C
        /// address for `sign-payment`, or a C-strkey for `sign-rule-create`.
        destination: String,
        /// First-5-last-5 redaction of `destination` for diagnostics.
        destination_redacted: String,
        /// The G base account of a muxed [`Self::ToolsetFirstInvokeGate::destination`].
        #[serde(default, skip_serializing_if = "Option::is_none")]
        destination_base: Option<String>,
        /// Asset identifier.
        asset: String,
        /// Minimum grant-bucket bound in stroops, decimal-string encoded.
        #[serde(with = "crate::wire_stroops::i64")]
        amount_min_stroops: i64,
        /// Maximum grant-bucket bound in stroops, decimal-string encoded.
        #[serde(with = "crate::wire_stroops::i64")]
        amount_max_stroops: i64,
    },

    /// [`ApprovalKind::TrustlineClawbackOptIn`] summary fields.
    TrustlineClawbackOptIn {
        /// CAIP-2 chain id.
        network: String,
        /// Asset code.
        code: String,
        /// First-5-last-5 redacted issuer G-strkey.
        issuer_redacted: String,
    },

    /// [`ApprovalKind::RuleProposalSimulated`] summary fields.
    ///
    /// Carries the full resolved rule definition (`definition`) so approval
    /// surfaces render every operator-relevant field (context type, every
    /// signer with its proposer tag, every policy, and the override flags) and
    /// the operator consents to what will be installed. Every field here is
    /// either public on-chain data or already redacted (`smart_account` itself
    /// is never exposed, only its redaction).
    RuleProposal {
        /// First-5-last-5 redacted smart-account C-strkey.
        smart_account_redacted: String,
        /// Network passphrase the proposal was simulated against.
        network_passphrase: String,
        /// CAIP-2 chain ID.
        chain_id: String,
        /// The fully-resolved rule definition snapshot.
        definition: ContextRuleProposalSnapshot,
        /// Hex-encoded `proposal_sha256` digest.
        proposal_sha256_hex: String,
        /// Pre-computed, non-secret one-line summary.
        summary_line: String,
    },

    /// [`ApprovalKind::MppChargeSimulated`] operator-visible terms.
    MppCharge {
        /// Owning wallet profile.
        profile: String,
        /// CAIP-2 chain identifier.
        chain_id: String,
        /// First-5-last-5 redacted payer G-strkey.
        payer_redacted: String,
        /// Bound request transport.
        transport: String,
        /// Bound HTTPS authority or MCP server identifier.
        authority: String,
        /// Bound HTTP path or MCP operation name.
        target: String,
        /// Canonical token amount.
        amount: String,
        /// Asset-contract C-strkey.
        currency: String,
        /// First-5-last-5 redacted recipient G- or C-strkey.
        recipient_redacted: String,
        /// Challenge expiry as Unix seconds.
        challenge_expires_at_unix: u64,
        /// Simulated transaction fee in stroops, decimal-string encoded.
        #[serde(with = "crate::wire_stroops::u32")]
        simulated_fee_stroops: u32,
    },

    /// [`ApprovalKind::Rejected`] tombstone: carries no summary data, only
    /// the kind name of the entry that was rejected.
    Rejected {
        /// `kind_name()` of the entry before it was rejected.
        original_kind_name: String,
    },

    /// [`ApprovalKind::Consumed`] tombstone: carries no summary data, only
    /// the kind name of the entry that was consumed, the value it was spent
    /// on, and what is known about the outcome.
    Consumed {
        /// `kind_name()` of the entry before it was consumed.
        original_kind_name: String,
        /// First-8-last-8 redaction of the value the approval was spent on:
        /// the transaction hash for a submission, the final-envelope digest
        /// of an x402 payment, or the proposal digest of a rule proposal.
        tx_hash_redacted: String,
        /// `confirmed` when the transaction reached a ledger, `unknown` while
        /// its outcome is still to be reconciled. A rule proposal is spent
        /// before its install starts, so its outcome stays `unknown`.
        outcome: String,
    },
}

/// Formats a trustline limit for wallet-controlled approval surfaces.
#[must_use]
pub fn format_trustline_limit(limit_stroops: Option<i64>) -> String {
    match limit_stroops {
        None => "unlimited".to_owned(),
        Some(0) => "0 stroops (removes the trustline)".to_owned(),
        Some(n) => format!("{n} stroops"),
    }
}

/// A view of validated lasting intent facts, serialized with a `kind` tag.
/// Amounts and the fee bound use decimal stroop strings. The memo preserves
/// its type, and the policy digest uses its first and last eight hex characters.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct IntentView {
    #[serde(flatten)]
    payload: IntentPayloadView,
    chain_id: String,
    source: String,
    policy_digest_short: String,
    memo: ClassicMemo,
    #[serde(with = "crate::wire_stroops::u32")]
    fee_at_most_stroops: u32,
}

/// The operation facts of an [`IntentView`]. Assets read `XLM` or
/// `CODE:ISSUER`.
#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum IntentPayloadView {
    /// A classic payment.
    Pay {
        /// The destination account.
        destination: String,
        /// The asset sent.
        asset: String,
        /// The amount, in stroops.
        #[serde(with = "crate::wire_stroops::i64")]
        amount_stroops: i64,
    },
    /// The creation of an account.
    CreateAccount {
        /// The new account.
        destination: String,
        /// The starting balance asset, always `XLM`.
        asset: String,
        /// The starting balance, in stroops.
        #[serde(with = "crate::wire_stroops::i64")]
        starting_balance_stroops: i64,
    },
    /// A trustline change.
    Trustline {
        /// The issuer account.
        issuer: String,
        /// The asset code.
        code: String,
        /// The limit, in stroops.
        #[serde(with = "crate::wire_stroops::i64")]
        limit_stroops: i64,
        /// The limit as text, which spells out removal and unlimited.
        limit: String,
    },
    /// An inbound claim.
    Claim {
        /// The claimable balance ID as a `B` strkey.
        balance_id_strkey: String,
        /// The asset claimed.
        asset: String,
        /// The amount, in stroops.
        #[serde(with = "crate::wire_stroops::i64")]
        amount_stroops: i64,
        /// The claimant account.
        claimant: String,
    },
    /// A classic-asset transfer to a contract.
    ContractPay {
        /// The full C recipient.
        destination: String,
        /// The asset sent.
        asset: String,
        /// The amount, in stroops.
        #[serde(with = "crate::wire_stroops::i64")]
        amount_stroops: i64,
        /// The inclusion bid the caller chose, in stroops.
        #[serde(with = "crate::wire_stroops::u32_opt")]
        explicit_inclusion_bid_stroops: Option<u32>,
    },
}

impl IntentView {
    /// Builds a display view from validated intent facts.
    #[must_use]
    pub fn new(intent: &super::intent::ClassicIntent) -> Self {
        use super::intent::{IntentAsset, IntentPayload, MemoFact};
        let asset_text = |asset: &IntentAsset| match asset {
            IntentAsset::Native => "XLM".to_owned(),
            IntentAsset::Issued { code, issuer } => format!("{code}:{issuer}"),
        };
        let payload = match intent.payload() {
            IntentPayload::Pay {
                destination,
                asset,
                amount_stroops,
            } => IntentPayloadView::Pay {
                destination: destination.clone(),
                asset: asset_text(asset),
                amount_stroops: *amount_stroops,
            },
            IntentPayload::CreateAccount {
                destination,
                starting_balance_stroops,
            } => IntentPayloadView::CreateAccount {
                destination: destination.clone(),
                asset: "XLM".to_owned(),
                starting_balance_stroops: *starting_balance_stroops,
            },
            IntentPayload::Trustline {
                issuer,
                code,
                limit_stroops,
            } => IntentPayloadView::Trustline {
                issuer: issuer.clone(),
                code: code.clone(),
                limit_stroops: *limit_stroops,
                limit: format_trustline_limit(
                    (*limit_stroops != i64::MAX).then_some(*limit_stroops),
                ),
            },
            IntentPayload::Claim {
                balance_id,
                asset,
                amount_stroops,
                claimant,
            } => IntentPayloadView::Claim {
                balance_id_strkey: intent_balance_strkey(balance_id),
                asset: asset_text(asset),
                amount_stroops: *amount_stroops,
                claimant: claimant.clone(),
            },
            IntentPayload::ContractPay {
                destination,
                asset,
                amount_stroops,
                explicit_inclusion_bid_stroops,
            } => IntentPayloadView::ContractPay {
                destination: destination.clone(),
                asset: asset_text(asset),
                amount_stroops: *amount_stroops,
                explicit_inclusion_bid_stroops: *explicit_inclusion_bid_stroops,
            },
        };
        let base = intent.base();
        let memo = match base.memo() {
            MemoFact::None => ClassicMemo::None,
            MemoFact::Text(text) => ClassicMemo::Text(text.clone()),
            MemoFact::Id(id) => ClassicMemo::Id(*id),
            MemoFact::Hash(hash) => ClassicMemo::Hash(*hash),
            MemoFact::Return(hash) => ClassicMemo::Return(*hash),
        };
        Self {
            payload,
            chain_id: base.chain_id().to_owned(),
            source: base.source().to_owned(),
            policy_digest_short: crate::hex::redact_hex_first8_last8(&crate::hex::encode(
                base.policy_digest(),
            )),
            memo,
            fee_at_most_stroops: base.fee_bound_stroops(),
        }
    }

    /// The operation facts.
    #[must_use]
    pub fn payload(&self) -> &IntentPayloadView {
        &self.payload
    }

    /// The CAIP-2 chain.
    #[must_use]
    pub fn chain_id(&self) -> &str {
        &self.chain_id
    }

    /// The effective source account.
    #[must_use]
    pub fn source(&self) -> &str {
        &self.source
    }

    /// The first and last eight hex characters of the policy digest.
    #[must_use]
    pub fn policy_digest_short(&self) -> &str {
        &self.policy_digest_short
    }

    /// The typed memo.
    #[must_use]
    pub fn memo(&self) -> &ClassicMemo {
        &self.memo
    }

    /// The fee bound in stroops: a per-operation bound for classic intents,
    /// or the total fee cap for a contract payment intent.
    /// A classic bound is the explicit per-operation fee when chosen,
    /// otherwise the tighter of the profile cap and the signed policy cap.
    #[must_use]
    pub fn fee_at_most_stroops(&self) -> u32 {
        self.fee_at_most_stroops
    }
}

#[allow(
    clippy::expect_used,
    reason = "ClassicIntent validates the 72-character lowercase XDR id"
)]
fn intent_balance_strkey(balance_id: &str) -> String {
    let hash = crate::hex::decode_hex32(&balance_id[8..]).expect("validated balance hash");
    format!("{}", stellar_strkey::ClaimableBalance::V0(hash))
}

/// The G base account of a muxed `M...` destination; `None` for any other.
fn muxed_base(destination: &str) -> Option<String> {
    crate::payment_accounts::PaymentAccount::parse(destination)
        .ok()
        .filter(|account| account.muxed_id().is_some())
        .map(|account| account.base_account().to_owned())
}

/// The summary of an envelope entry, decoded from its envelope, or
/// [`ApprovalSummaryView::Inconsistent`] when the entry fails
/// [`classic_summary_for_entry`].
fn classic_summary_view(kind_name: &'static str, entry: ClassicEntry<'_>) -> ApprovalSummaryView {
    match classic_summary_for_entry(entry) {
        Ok(summary) => summary_view(summary),
        Err(error) => ApprovalSummaryView::Inconsistent {
            original_kind_name: kind_name.to_owned(),
            reason: error.message(),
        },
    }
}

fn summary_view(summary: ClassicSummary) -> ApprovalSummaryView {
    let ClassicSummary {
        source,
        fee_stroops,
        seq_num,
        memo,
        operation,
    } = summary;
    // `classic_entry_summary` decodes each kind with the operations that kind
    // accepts, so the operation determines the view.
    match operation {
        ClassicOperation::Payment {
            destination,
            asset,
            amount_stroops,
        } => ApprovalSummaryView::Payment {
            source,
            to_base: muxed_base(&destination),
            to: destination,
            amount_stroops,
            asset,
            dest_asset: None,
            dest_amount_stroops: None,
            memo,
            fee_stroops,
            seq_num,
            inclusion_fee_stroops: None,
            resource_fee_stroops: None,
        },
        ClassicOperation::PathPayment {
            destination,
            send_asset,
            send_amount_stroops,
            dest_asset,
            dest_amount_stroops,
        } => ApprovalSummaryView::Payment {
            source,
            to_base: muxed_base(&destination),
            to: destination,
            amount_stroops: send_amount_stroops,
            asset: send_asset,
            dest_asset: Some(dest_asset),
            dest_amount_stroops: Some(dest_amount_stroops),
            memo,
            fee_stroops,
            seq_num,
            inclusion_fee_stroops: None,
            resource_fee_stroops: None,
        },
        ClassicOperation::CreateAccount {
            destination,
            starting_balance_stroops,
        } => ApprovalSummaryView::Payment {
            source,
            to: destination,
            to_base: None,
            amount_stroops: starting_balance_stroops,
            asset: "XLM".to_owned(),
            dest_asset: None,
            dest_amount_stroops: None,
            memo,
            fee_stroops,
            seq_num,
            inclusion_fee_stroops: None,
            resource_fee_stroops: None,
        },
        ClassicOperation::SacTransfer {
            destination,
            asset,
            amount_stroops,
            inclusion_fee_stroops,
            resource_fee_stroops,
        } => ApprovalSummaryView::Payment {
            source,
            to: destination,
            to_base: None,
            amount_stroops,
            asset,
            dest_asset: None,
            dest_amount_stroops: None,
            memo,
            fee_stroops,
            seq_num,
            inclusion_fee_stroops,
            resource_fee_stroops,
        },
        ClassicOperation::ChangeTrust {
            asset_code,
            asset_issuer,
            limit_stroops,
        } => ApprovalSummaryView::Trustline {
            holder: source,
            asset_code,
            asset_issuer,
            limit_stroops,
            fee_stroops,
            seq_num,
            memo,
        },
        ClassicOperation::ClaimClaimableBalance {
            balance_id_strkey, ..
        } => ApprovalSummaryView::Claim {
            balance_id_strkey,
            source,
            fee_stroops,
            seq_num,
            memo,
        },
    }
}

impl PendingApprovalView {
    /// Builds C consent and response display from a retained entry and intent.
    /// Reopened entries require the same verified policy binding. No cap or
    /// origin is trusted from stored display metadata.
    ///
    /// # Errors
    /// Returns `approval.binding_mismatch` for disagreeing chains,
    /// `approval.presence_policy_unavailable` for an unbound or incompatible
    /// policy, `approval.entry_inconsistent` for mismatched facts, and the
    /// closed SAC reasons for invalid data or insufficient fee consent.
    pub fn sac_payment(
        requirements: crate::profile::ProtectionRequirements,
        entry: &PendingApproval,
        intent: &super::ClassicIntent,
        policy: Option<&crate::mainnet::verified_policy::VerifiedPolicy>,
        now_unix_ms: u64,
    ) -> Result<Self, crate::error::WalletError> {
        use crate::sac_payment::{
            ContractTransferFeeCap, ContractTransferFeeLimits, SacPaymentError,
        };
        let payment = super::attest::sac_entry_payment(&entry.kind)?;
        let context = payment.context();
        let summary = payment.summary();
        let super::IntentPayload::ContractPay {
            explicit_inclusion_bid_stroops,
            ..
        } = intent.payload()
        else {
            return Err(super::inconsistent("contract payment intent is required"));
        };
        let base = intent.base();
        if requirements.chain() != context.chain() || base.chain_id() != context.chain().caip2_str()
        {
            return Err(crate::WalletError::Approval(
                crate::ApprovalFailure::BindingMismatch {
                    detail: "the contract consent chains differ".to_owned(),
                },
            ));
        }
        if base.source() != summary.source
            || base.policy_digest() != &policy.map_or([0; 32], |policy| policy.digest())
            || base.memo() != &super::MemoFact::None
            || intent.payload() != &payment.intent_payload(*explicit_inclusion_bid_stroops)
        {
            return Err(super::inconsistent(
                "contract intent differs from its payment or policy",
            ));
        }
        if policy.is_some_and(|policy| {
            policy
                .checked_requirements()
                .is_none_or(|scope| scope.chain() != requirements.chain())
        }) || (requirements.is_protected()
            && policy.is_none_or(|policy| policy.checked_requirements() != Some(requirements)))
        {
            return Err(crate::WalletError::Approval(
                crate::ApprovalFailure::PresencePolicyUnavailable,
            ));
        }
        let (cap, origin) =
            match policy.and_then(|policy| policy.contract_transfer_max_fee_stroops()) {
                Some(cap) => (cap, "signed_policy"),
                None if requirements.is_protected() => {
                    return Err(SacPaymentError::FeeConsentRequired.into());
                }
                None => (
                    crate::policy::v1::schema::DEFAULT_CONTRACT_TRANSFER_MAX_FEE_STROOPS,
                    "testnet_default",
                ),
            };
        let total_cap_stroops = cap.min(base.fee_bound_stroops());
        crate::sac_payment::validate_sac_payment_data(
            &payment,
            *explicit_inclusion_bid_stroops,
            ContractTransferFeeLimits {
                total: ContractTransferFeeCap {
                    stroops: total_cap_stroops,
                    signed: false,
                },
            },
        )?;
        let mut view = Self::with_summary(entry, now_unix_ms, summary_view(summary));
        view.sac_fee_consent = Some(SacFeeConsentView {
            total_cap_stroops,
            origin,
        });
        Ok(view)
    }

    /// Builds a display view from a stored entry.
    ///
    /// A classic entry's summary is decoded from its envelope; its stored
    /// `summary_*` fields are not read. A contextual contract payment also
    /// requires its stored summary to agree with the envelope.
    pub(super) fn from_entry(entry: &PendingApproval, now_unix_ms: u64) -> Self {
        let summary = if let Err(error) = super::verify_entry_terms(&entry.kind) {
            ApprovalSummaryView::Inconsistent {
                original_kind_name: entry.kind.kind_name().to_owned(),
                reason: error.message(),
            }
        } else {
            match &entry.kind {
                ApprovalKind::X402Payment {
                    root_invocation_xdr,
                    home_domain,
                    ..
                } => {
                    use stellar_xdr::ReadXdr as _;
                    let terms = stellar_xdr::SorobanAuthorizedInvocation::from_xdr_base64(
                        root_invocation_xdr,
                        stellar_agent_xdr_limits::untrusted_decode_limits(
                            root_invocation_xdr.len(),
                        ),
                    )
                    .ok()
                    .as_ref()
                    .and_then(super::store::x402_transfer_terms);
                    ApprovalSummaryView::X402Payment {
                        payee: terms.as_ref().map(|terms| terms.payee.clone()),
                        amount: terms.as_ref().map(|terms| terms.amount.to_string()),
                        asset: terms.map(|terms| terms.asset),
                        home_domain: home_domain.clone(),
                    }
                }

                ApprovalKind::PaymentSimulated {
                    sac_payment_context: Some(_),
                    ..
                } => classic_summary_view(
                    entry.kind.kind_name(),
                    ClassicEntry::SacPayment(&entry.kind),
                ),
                ApprovalKind::PaymentSimulated {
                    envelope_xdr_b64,
                    envelope_sha256_hex,
                    ..
                } => classic_summary_view(
                    entry.kind.kind_name(),
                    ClassicEntry::Classic {
                        envelope_xdr_b64,
                        envelope_sha256_hex,
                        classic_kind: ClassicTransactionKind::Payment,
                    },
                ),
                ApprovalKind::TrustlineSimulated {
                    envelope_xdr_b64,
                    envelope_sha256_hex,
                    ..
                } => classic_summary_view(
                    entry.kind.kind_name(),
                    ClassicEntry::Classic {
                        envelope_xdr_b64,
                        envelope_sha256_hex,
                        classic_kind: ClassicTransactionKind::Trustline,
                    },
                ),
                ApprovalKind::ClaimSimulated {
                    envelope_xdr_b64,
                    envelope_sha256_hex,
                    ..
                } => classic_summary_view(
                    entry.kind.kind_name(),
                    ClassicEntry::Classic {
                        envelope_xdr_b64,
                        envelope_sha256_hex,
                        classic_kind: ClassicTransactionKind::Claim,
                    },
                ),
                ApprovalKind::SignWithPasskey {
                    smart_account_redacted,
                    rule_ids,
                    rp_id,
                    ..
                } => ApprovalSummaryView::SignWithPasskey {
                    smart_account_redacted: smart_account_redacted.clone(),
                    rule_ids: rule_ids.clone(),
                    rp_id: rp_id.clone(),
                },
                ApprovalKind::RegisterPasskey {
                    smart_account_redacted,
                    rule_ids,
                    rp_id,
                    ..
                } => ApprovalSummaryView::RegisterPasskey {
                    smart_account_redacted: smart_account_redacted.clone(),
                    rule_ids: rule_ids.clone(),
                    rp_id: rp_id.clone(),
                },
                ApprovalKind::ToolsetFirstInvokeGate {
                    toolset_name,
                    install_id,
                    package_version,
                    package_shasum,
                    capability,
                    destination,
                    asset,
                    amount_min_stroops,
                    amount_max_stroops,
                } => ApprovalSummaryView::ToolsetFirstInvokeGate {
                    toolset_name: toolset_name.clone(),
                    install_id: install_id.clone(),
                    package_version: package_version.clone(),
                    package_shasum_short: package_shasum.chars().take(12).collect(),
                    capability: capability.clone(),
                    destination: destination.clone(),
                    destination_redacted: redact_g_strkey(destination),
                    destination_base: muxed_base(destination),
                    asset: asset.clone(),
                    amount_min_stroops: *amount_min_stroops,
                    amount_max_stroops: *amount_max_stroops,
                },
                ApprovalKind::TrustlineClawbackOptIn {
                    network,
                    code,
                    issuer,
                } => ApprovalSummaryView::TrustlineClawbackOptIn {
                    network: network.clone(),
                    code: code.clone(),
                    issuer_redacted: redact_g_strkey(issuer),
                },
                ApprovalKind::RuleProposalSimulated {
                    smart_account_redacted,
                    network_passphrase,
                    chain_id,
                    definition,
                    proposal_sha256,
                    summary_line,
                    ..
                } => ApprovalSummaryView::RuleProposal {
                    smart_account_redacted: smart_account_redacted.clone(),
                    network_passphrase: network_passphrase.clone(),
                    chain_id: chain_id.clone(),
                    definition: definition.clone(),
                    proposal_sha256_hex: crate::hex::encode(proposal_sha256),
                    summary_line: summary_line.clone(),
                },
                ApprovalKind::MppChargeSimulated {
                    profile,
                    chain_id,
                    payer,
                    transport,
                    authority,
                    target,
                    amount,
                    currency,
                    recipient,
                    challenge_expires_at_unix,
                    simulated_fee_stroops,
                    ..
                } => ApprovalSummaryView::MppCharge {
                    profile: profile.clone(),
                    chain_id: chain_id.clone(),
                    payer_redacted: redact_g_strkey(payer),
                    transport: transport.clone(),
                    authority: authority.clone(),
                    target: target.clone(),
                    amount: amount.clone(),
                    currency: currency.clone(),
                    recipient_redacted: redact_g_strkey(recipient),
                    challenge_expires_at_unix: *challenge_expires_at_unix,
                    simulated_fee_stroops: *simulated_fee_stroops,
                },
                ApprovalKind::Rejected { original_kind_name } => ApprovalSummaryView::Rejected {
                    original_kind_name: original_kind_name.clone(),
                },
                ApprovalKind::Consumed {
                    original_kind_name,
                    tx_hash,
                    outcome,
                } => ApprovalSummaryView::Consumed {
                    original_kind_name: original_kind_name.clone(),
                    tx_hash_redacted: redact_tx_hash(tx_hash),
                    outcome: outcome.label().to_owned(),
                },
            }
        };

        Self::with_summary(entry, now_unix_ms, summary)
    }

    fn with_summary(
        entry: &PendingApproval,
        now_unix_ms: u64,
        summary: ApprovalSummaryView,
    ) -> Self {
        let attested = match &entry.kind {
            ApprovalKind::X402Payment { .. }
            | ApprovalKind::PaymentSimulated { .. }
            | ApprovalKind::ClaimSimulated { .. }
            | ApprovalKind::TrustlineSimulated { .. }
            | ApprovalKind::TrustlineClawbackOptIn { .. }
            | ApprovalKind::RuleProposalSimulated { .. }
            | ApprovalKind::MppChargeSimulated { .. } => entry.attestation_blob_b64.is_some(),
            ApprovalKind::SignWithPasskey { .. } => entry.passkey_assertion.is_some(),
            ApprovalKind::RegisterPasskey {
                registration_input, ..
            } => registration_input.is_some(),
            ApprovalKind::ToolsetFirstInvokeGate { .. }
            | ApprovalKind::Rejected { .. }
            | ApprovalKind::Consumed { .. } => false,
        };

        Self {
            approval_nonce: entry.approval_nonce.clone(),
            kind_name: entry.kind.kind_name(),
            created_at_unix_ms: entry.created_at_unix_ms,
            expires_at_unix_ms: entry.expires_at_unix_ms,
            reason: entry.reason.clone(),
            expired: entry.is_expired(now_unix_ms),
            attested,
            summary,
            sac_fee_consent: None,
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        reason = "test-only; panics acceptable in unit tests"
    )]

    // ChangeTrust with transaction source [1; 32] and operation source [2; 32].
    const CHANGE_TRUST_ENVELOPE: &str = concat!(
        "AAAAAgAAAAABAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQAAAGQAAAAAAAAAAQAAAAAA",
        "AAAAAAAAAQAAAAEAAAAAAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgIAAAAGAAAAAVVT",
        "REMAAAAABAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAR//////////wAAAAAAAAAA",
    );

    use super::super::fixtures;
    use super::super::store::{DEFAULT_TTL_MS, PendingApproval, PendingApprovalStore};
    use super::super::user_id::process_uid_for_attestation;
    use super::*;
    use tempfile::TempDir;

    fn testnet_requirements() -> crate::profile::ProtectionRequirements {
        crate::profile::ProtectionRequirements::derive(crate::profile::caip2::Caip2::Testnet, None)
            .unwrap()
    }

    const TEST_NOW_MS: u64 = 1_700_000_000_000;

    #[test]
    #[serial_test::serial]
    fn protected_local_views_keep_actual_scope() {
        use crate::approval::{IntentAsset, mainnet_fixtures::MainnetConsentFixture};
        use crate::profile::{ProtectionRequirements, caip2::Caip2};
        for chain in [Caip2::Mainnet, Caip2::Testnet] {
            let fixture = MainnetConsentFixture::on_chain("local-view", chain);
            let requirements = fixture.profile().protection_requirements();
            let entry = fixtures::sac_payment_pending(chain, IntentAsset::Native);
            let now = entry.created_at_unix_ms;
            let unsigned = fixtures::sac_payment_intent(&entry, [0; 32], 1_000_000);
            assert_eq!(
                PendingApprovalView::sac_payment(requirements, &entry, &unsigned, None, now)
                    .unwrap_err()
                    .code(),
                "approval.presence_policy_unavailable"
            );
            let policy = fixture.current_policy();
            let intent = fixtures::sac_payment_intent(&entry, policy.digest(), 1_000_000);
            assert_eq!(
                PendingApprovalView::sac_payment(requirements, &entry, &intent, Some(&policy), now)
                    .unwrap_err()
                    .code(),
                "validation.contract_transfer_fee_cap_required"
            );
            let other = if chain == Caip2::Mainnet {
                Caip2::Testnet
            } else {
                Caip2::Mainnet
            };
            assert_eq!(
                PendingApprovalView::sac_payment(
                    ProtectionRequirements::derive(other, None).unwrap(),
                    &entry,
                    &intent,
                    Some(&policy),
                    now
                )
                .unwrap_err()
                .code(),
                "approval.binding_mismatch"
            );
            let foreign = fixtures::sac_payment_pending(other, IntentAsset::Native);
            let foreign_intent = fixtures::sac_payment_intent(&foreign, policy.digest(), 1_000_000);
            assert_eq!(
                PendingApprovalView::sac_payment(
                    ProtectionRequirements::derive(other, None).unwrap(),
                    &foreign,
                    &foreign_intent,
                    Some(&policy),
                    now
                )
                .unwrap_err()
                .code(),
                "approval.presence_policy_unavailable"
            );
            let body = fixture.policy_body(
                2,
                &[&stellar_agent_test_support::webauthn::fixture_authenticator()],
            );
            fixture.write_signed(&format!(
                "contract_transfer_max_fee_stroops = 700000\n{body}"
            ));
            let policy = fixture.current_policy();
            for asset in [
                IntentAsset::Native,
                IntentAsset::Issued {
                    code: "USD".into(),
                    issuer: DEST.into(),
                },
            ] {
                let entry = fixtures::sac_payment_pending(chain, asset);
                let intent = fixtures::sac_payment_intent(&entry, policy.digest(), 900_000);
                let bytes = serde_json::to_vec(&intent).unwrap();
                let view = PendingApprovalView::sac_payment(
                    requirements,
                    &entry,
                    &intent,
                    Some(&policy),
                    now,
                )
                .unwrap();
                assert_eq!(view.sac_fee_consent.unwrap().origin, "signed_policy");
                assert_eq!(intent.base().chain_id(), chain.caip2_str());
                assert_eq!(serde_json::to_vec(&intent).unwrap(), bytes);
            }
        }
    }

    fn refuses_sac_policy_scope(scope: Option<crate::profile::ProtectionRequirements>) {
        use crate::approval::{IntentAsset, mainnet_fixtures::MainnetConsentFixture};
        use crate::profile::caip2::Caip2;
        let fixture = MainnetConsentFixture::on_chain("sac-scope", Caip2::Testnet);
        let policy = crate::mainnet::verified_policy::VerifiedPolicy::from_verified(
            1,
            b"sac-scope",
            [0; 32],
            fixture.current_policy().engine(),
            None,
            Some(700_000),
            scope,
        );
        let entry = fixtures::sac_payment_pending(Caip2::Testnet, IntentAsset::Native);
        let intent = fixtures::sac_payment_intent(&entry, policy.digest(), 1_000_000);
        // The unbound policy must refuse even on standard testnet, where
        // the additional protected-scope equality check cannot mask it.
        let requirements = if scope.is_none() {
            testnet_requirements()
        } else {
            fixture.profile().protection_requirements()
        };
        assert_eq!(
            PendingApprovalView::sac_payment(
                requirements,
                &entry,
                &intent,
                Some(&policy),
                entry.created_at_unix_ms,
            )
            .unwrap_err()
            .code(),
            "approval.presence_policy_unavailable"
        );
    }

    #[test]
    #[serial_test::serial]
    fn sac_refuses_unbound_policy() {
        refuses_sac_policy_scope(None);
    }

    #[test]
    #[serial_test::serial]
    fn sac_refuses_standard_policy() {
        refuses_sac_policy_scope(Some(testnet_requirements()));
    }

    #[test]
    #[serial_test::serial]
    fn contract_consent_checks_intent_policy_and_fee_parts() {
        use crate::approval::{IntentAsset, mainnet_fixtures::MainnetConsentFixture};
        use crate::profile::caip2::Caip2;
        let fixture = MainnetConsentFixture::on_chain("consent", Caip2::Testnet);
        let entry = fixtures::sac_payment_pending(Caip2::Testnet, IntentAsset::Native);
        let now = entry.created_at_unix_ms;
        let intent = fixtures::sac_payment_intent(&entry, [0; 32], 1_000_000);
        let view =
            PendingApprovalView::sac_payment(testnet_requirements(), &entry, &intent, None, now)
                .unwrap();
        let json = serde_json::to_value(&view).unwrap();
        assert_eq!(
            json["sac_fee_consent"],
            serde_json::json!({"total_cap_stroops":"1000000", "origin":"testnet_default"})
        );
        assert_eq!(json["summary"]["fee_stroops"], "500100");
        assert_eq!(json["summary"]["inclusion_fee_stroops"], "100");
        assert_eq!(json["summary"]["resource_fee_stroops"], "500000");
        assert_eq!(
            json["summary"]["to"],
            "CABAEAQCAIBAEAQCAIBAEAQCAIBAEAQCAIBAEAQCAIBAEAQCAIBAFNSZ"
        );
        for (member, value) in [
            ("chain_id", serde_json::json!("stellar:mainnet")),
            ("source", serde_json::json!(DEST)),
            ("policy_digest", serde_json::json!("11".repeat(32))),
            ("memo", serde_json::json!({"text":"unexpected"})),
        ] {
            let mut raw = serde_json::to_value(&intent).unwrap();
            raw["base"][member] = value;
            let changed = serde_json::from_value(raw).unwrap();
            assert_eq!(
                PendingApprovalView::sac_payment(
                    testnet_requirements(),
                    &entry,
                    &changed,
                    None,
                    now
                )
                .unwrap_err()
                .code(),
                if member == "chain_id" {
                    "approval.binding_mismatch"
                } else {
                    "approval.entry_inconsistent"
                },
                "{member}"
            );
        }
        let lower = fixtures::sac_payment_intent(&entry, [0; 32], 500_099);
        let mut wrong_bid = serde_json::to_value(&intent).unwrap();
        wrong_bid["payload"]["contract_pay"]["explicit_inclusion_bid_stroops"] =
            serde_json::json!("101");
        assert_eq!(
            PendingApprovalView::sac_payment(
                testnet_requirements(),
                &entry,
                &serde_json::from_value(wrong_bid).unwrap(),
                None,
                now
            )
            .unwrap_err()
            .code(),
            "validation.contract_payment_invalid"
        );
        let mut raw = serde_json::to_value(&intent).unwrap();
        raw["payload"] = serde_json::json!({"pay": {
            "destination": DEST, "amount_stroops":"1", "asset":"native"
        }});
        assert_eq!(
            PendingApprovalView::sac_payment(
                testnet_requirements(),
                &entry,
                &serde_json::from_value(raw).unwrap(),
                None,
                now
            )
            .unwrap_err()
            .code(),
            "approval.entry_inconsistent"
        );
        for (member, value) in [
            (
                "destination",
                serde_json::json!("CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAD2KM"),
            ),
            ("amount_stroops", serde_json::json!("2")),
            (
                "asset",
                serde_json::json!({"issued":{"code":"USD","issuer":DEST}}),
            ),
        ] {
            let mut raw = serde_json::to_value(&intent).unwrap();
            raw["payload"]["contract_pay"][member] = value;
            let changed = serde_json::from_value(raw).unwrap();
            assert_eq!(
                PendingApprovalView::sac_payment(
                    testnet_requirements(),
                    &entry,
                    &changed,
                    None,
                    now
                )
                .unwrap_err()
                .code(),
                "approval.entry_inconsistent",
                "{member}"
            );
        }
        for defect in 0..3 {
            let mut invalid = entry.clone();
            if let ApprovalKind::PaymentSimulated {
                summary_amount_stroops,
                sac_payment_context,
                envelope_sha256_hex,
                ..
            } = &mut invalid.kind
            {
                match defect {
                    0 => *sac_payment_context = None,
                    1 => *summary_amount_stroops = 2,
                    _ => *envelope_sha256_hex = "00".repeat(32),
                }
            }
            assert_eq!(
                PendingApprovalView::sac_payment(
                    testnet_requirements(),
                    &invalid,
                    &intent,
                    None,
                    now
                )
                .unwrap_err()
                .code(),
                "approval.entry_inconsistent"
            );
        }
        assert_eq!(
            PendingApprovalView::sac_payment(testnet_requirements(), &entry, &lower, None, now)
                .unwrap_err()
                .code(),
            "validation.contract_transfer_fee_exceeded"
        );
        let mainnet = fixtures::sac_payment_pending(Caip2::Mainnet, IntentAsset::Native);
        let main_intent = fixtures::sac_payment_intent(&mainnet, [0; 32], 1_000_000);
        assert_eq!(
            PendingApprovalView::sac_payment(
                crate::profile::ProtectionRequirements::derive(Caip2::Mainnet, None).unwrap(),
                &mainnet,
                &main_intent,
                None,
                now
            )
            .unwrap_err()
            .code(),
            "approval.presence_policy_unavailable"
        );
        let body = fixture.policy_body(
            2,
            &[&stellar_agent_test_support::webauthn::fixture_authenticator()],
        );
        fixture.write_signed(&format!(
            "contract_transfer_max_fee_stroops = 700000\n{body}"
        ));
        let policy = fixture.current_policy();
        let signed = fixtures::sac_payment_intent(&entry, policy.digest(), 900_000);
        let signed_view = PendingApprovalView::sac_payment(
            testnet_requirements(),
            &entry,
            &signed,
            Some(&policy),
            now,
        )
        .unwrap();
        assert_eq!(
            serde_json::to_value(signed_view).unwrap()["sac_fee_consent"],
            serde_json::json!({"total_cap_stroops":"700000", "origin":"signed_policy"})
        );
        assert_eq!(
            PendingApprovalView::sac_payment(
                testnet_requirements(),
                &entry,
                &intent,
                Some(&policy),
                now
            )
            .unwrap_err()
            .code(),
            "approval.entry_inconsistent"
        );
    }
    #[test]
    fn contract_consent_preserves_verified_entry_fields() {
        use crate::approval::IntentAsset;
        use crate::profile::caip2::Caip2;
        let mut entry = fixtures::sac_payment_pending(Caip2::Testnet, IntentAsset::Native);
        entry.reason = Some("review the contract transfer".into());
        entry.attestation_blob_b64 = Some("attested".into());
        let intent = fixtures::sac_payment_intent(&entry, [0; 32], 1_000_000);
        for now in [entry.created_at_unix_ms, entry.expires_at_unix_ms] {
            let view = PendingApprovalView::sac_payment(
                testnet_requirements(),
                &entry,
                &intent,
                None,
                now,
            )
            .unwrap();
            let mut bound = serde_json::to_value(view).unwrap();
            bound.as_object_mut().unwrap().remove("sac_fee_consent");
            assert_eq!(
                bound,
                serde_json::to_value(PendingApprovalView::from_entry(&entry, now)).unwrap()
            );
            assert_eq!(bound["approval_nonce"], entry.approval_nonce);
            assert_eq!(bound["kind_name"], "PaymentSimulated");
            assert_eq!(bound["created_at_unix_ms"], entry.created_at_unix_ms);
            assert_eq!(bound["expires_at_unix_ms"], entry.expires_at_unix_ms);
            assert_eq!(bound["reason"], "review the contract transfer");
            assert_eq!(bound["attested"], true);
            assert_eq!(bound["expired"], now == entry.expires_at_unix_ms);
        }
        for field in 0..9 {
            let mut invalid = entry.clone();
            let ApprovalKind::PaymentSimulated {
                summary_to,
                summary_amount_stroops,
                summary_asset,
                summary_memo,
                summary_simulated_fee_stroops,
                summary_simulated_seq_num,
                envelope_xdr_b64,
                envelope_sha256_hex,
                sac_payment_context,
            } = &mut invalid.kind
            else {
                unreachable!();
            };
            match field {
                0 => {
                    *summary_to = "CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAD2KM".into()
                }
                1 => *summary_amount_stroops += 1,
                2 => *summary_asset = "USD".into(),
                3 => *summary_memo = Some("memo".into()),
                4 => *summary_simulated_fee_stroops += 1,
                5 => *summary_simulated_seq_num += 1,
                6 => *envelope_sha256_hex = "00".repeat(32),
                7 => *envelope_sha256_hex = "invalid digest".into(),
                _ => {
                    *envelope_xdr_b64 = "invalid XDR".into();
                    *envelope_sha256_hex = crate::hex::encode(
                        &super::super::subject::approval_subject_classic(envelope_xdr_b64),
                    );
                    assert!(sac_payment_context.is_some());
                }
            }
            assert_eq!(
                PendingApprovalView::sac_payment(
                    testnet_requirements(),
                    &invalid,
                    &intent,
                    None,
                    entry.created_at_unix_ms
                )
                .unwrap_err()
                .code(),
                "approval.entry_inconsistent",
                "field {field}"
            );
        }
    }

    const TESTNET_PASSPHRASE: &str = "Test SDF Network ; September 2015";
    const TESTNET_USDC_ISSUER: &str = "GBBD47IF6LWK7P7MDEVSCWR7DPUWV3NY3DTQEVFL4NAT4AQH3ZLLFLA5";
    const SOURCE: &str = "GAQAA5L65LSYH7CQ3VTJ7F3HHLGCL3DSLAR2Y47263D56MNNGHSQSTVY";
    const DEST: &str = "GBPXXOA5N4JYPESHAADMQKBPWZWQDQ64ZV6ZL2S3LAGW4SY7NTCMWIVL";
    const OTHER: &str = "GA5ZSEJYB37JRC5AVCIA5MOP4RHTM335X2KGX3IHOJAPP5RE34K4KZVN";
    /// The operation source of `CHANGE_TRUST_ENVELOPE`: the key `[2; 32]`.
    const OP_SOURCE: &str = "GABAEAQCAIBAEAQCAIBAEAQCAIBAEAQCAIBAEAQCAIBAEAQCAIBAEJXA";
    /// The issuer of `CHANGE_TRUST_ENVELOPE`: the key `[4; 32]`.
    const ISSUER_04: &str = "GACAIBAEAQCAIBAEAQCAIBAEAQCAIBAEAQCAIBAEAQCAIBAEAQCAJJHP";

    fn uid() -> String {
        process_uid_for_attestation().expect("UID available on test host")
    }

    fn open_store(dir: &TempDir) -> PendingApprovalStore {
        PendingApprovalStore::open(dir.path().join("default.toml")).unwrap()
    }

    #[test]
    fn snapshot_of_empty_store_is_empty() {
        let dir = TempDir::new().unwrap();
        let store = open_store(&dir);
        assert!(store.snapshot(TEST_NOW_MS).is_empty());
    }

    #[test]
    fn snapshot_renders_payment_simulated() {
        let dir = TempDir::new().unwrap();
        let mut store = open_store(&dir);
        let entry = fixtures::payment_pending(
            SOURCE,
            DEST,
            "XLM",
            2_500_000,
            Some("hello"),
            100,
            1,
            uid(),
            DEFAULT_TTL_MS,
        );
        let nonce = entry.approval_nonce.clone();
        store.insert(entry, TEST_NOW_MS).unwrap();

        let views = store.snapshot(TEST_NOW_MS);
        assert_eq!(views.len(), 1);
        let view = &views[0];
        assert!(
            serde_json::to_value(view)
                .unwrap()
                .get("sac_fee_consent")
                .is_none()
        );
        assert_eq!(view.approval_nonce, nonce);
        assert_eq!(view.kind_name, "PaymentSimulated");
        assert!(!view.expired);
        assert!(!view.attested);
        assert_eq!(
            view.summary,
            ApprovalSummaryView::Payment {
                source: SOURCE.to_owned(),
                to: DEST.to_owned(),
                to_base: None,
                amount_stroops: 2_500_000,
                asset: "XLM".to_owned(),
                dest_asset: None,
                dest_amount_stroops: None,
                memo: ClassicMemo::Text("hello".to_owned()),
                fee_stroops: 100,
                seq_num: 1,
                inclusion_fee_stroops: None,
                resource_fee_stroops: None,
            }
        );
    }

    #[test]
    fn snapshot_marks_payment_attested_after_record_attestation() {
        let dir = TempDir::new().unwrap();
        let mut store = open_store(&dir);
        let entry = fixtures::payment_pending(
            SOURCE,
            DEST,
            "XLM",
            1_000,
            None,
            100,
            1,
            uid(),
            DEFAULT_TTL_MS,
        );
        let nonce = entry.approval_nonce.clone();
        store.insert(entry, TEST_NOW_MS).unwrap();
        store
            .record_attestation(
                &nonce,
                [0x11u8; 32],
                crate::approval::AttestedApprover::Local,
            )
            .unwrap();

        let views = store.snapshot(TEST_NOW_MS);
        assert!(
            views[0].attested,
            "attested payment must report attested=true"
        );
    }

    #[test]
    fn snapshot_renders_claim_simulated() {
        let dir = TempDir::new().unwrap();
        let mut store = open_store(&dir);
        let entry = fixtures::claim_pending(
            SOURCE,
            [0x0a; 32],
            Some(("XLM", 500)),
            100,
            1,
            uid(),
            DEFAULT_TTL_MS,
        );
        store.insert(entry, TEST_NOW_MS).unwrap();

        let views = store.snapshot(TEST_NOW_MS);
        assert_eq!(views[0].kind_name, "ClaimSimulated");
        assert_eq!(
            views[0].summary,
            ApprovalSummaryView::Claim {
                balance_id_strkey: fixtures::balance_ids([0x0a; 32]).1,
                source: SOURCE.to_owned(),
                fee_stroops: 100,
                seq_num: 1,
                memo: ClassicMemo::None,
            }
        );
    }

    #[test]
    fn snapshot_renders_sign_with_passkey() {
        let dir = TempDir::new().unwrap();
        let mut store = open_store(&dir);
        let entry = PendingApproval::new_passkey_pending(
            [0x01u8; 32],
            vec![0u8; 32],
            "CAAAA...BBBBB".to_owned(),
            vec![0],
            [0x02u8; 32],
            "localhost".to_owned(),
            uid(),
            DEFAULT_TTL_MS,
        )
        .unwrap();
        store.insert(entry, TEST_NOW_MS).unwrap();

        let views = store.snapshot(TEST_NOW_MS);
        assert_eq!(views[0].kind_name, "SignWithPasskey");
        assert!(!views[0].attested);
        assert!(matches!(
            views[0].summary,
            ApprovalSummaryView::SignWithPasskey { .. }
        ));
    }

    #[test]
    fn snapshot_renders_register_passkey() {
        let dir = TempDir::new().unwrap();
        let mut store = open_store(&dir);
        let entry = PendingApproval::new_register_passkey_pending(
            "CAAAA...BBBBB".to_owned(),
            vec![0],
            [0x03u8; 32],
            "localhost".to_owned(),
            [0x04u8; 32],
            uid(),
            DEFAULT_TTL_MS,
        )
        .unwrap();
        store.insert(entry, TEST_NOW_MS).unwrap();

        let views = store.snapshot(TEST_NOW_MS);
        assert_eq!(views[0].kind_name, "RegisterPasskey");
        assert!(matches!(
            views[0].summary,
            ApprovalSummaryView::RegisterPasskey { .. }
        ));
    }

    /// The M address of the key of [`DEST`] with ID `u64::MAX`.
    fn dest_m_max() -> String {
        let key = stellar_strkey::ed25519::PublicKey::from_string(DEST)
            .unwrap()
            .0;
        stellar_strkey::ed25519::MuxedAccount {
            ed25519: key,
            id: u64::MAX,
        }
        .to_string()
        .to_string()
    }

    /// The payment view reads the destination from the envelope, so a stored
    /// summary that names the base account does not change it. The toolset
    /// view carries the validated stored destination in full.
    #[test]
    fn payment_and_toolset_views_carry_the_complete_maximum_id_m_address() {
        let muxed = dest_m_max();
        let dir = TempDir::new().unwrap();
        let mut store = open_store(&dir);
        let envelope = fixtures::payment_envelope(SOURCE, &muxed, "XLM", 1_000, None, 100, 1);
        let payment = PendingApproval::new_payment_pending(
            envelope.clone(),
            envelope.as_bytes(),
            DEST.to_owned(),
            1_000,
            "XLM".to_owned(),
            None,
            100,
            1,
            uid(),
            DEFAULT_TTL_MS,
        )
        .unwrap();
        let gate = PendingApproval::new_toolset_first_invoke_gate_pending(
            "my-toolset".to_owned(),
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_owned(),
            "1.0.0".to_owned(),
            "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd".to_owned(),
            "sign-payment".to_owned(),
            muxed.clone(),
            "XLM".to_owned(),
            0,
            1_000_000,
            uid(),
            DEFAULT_TTL_MS,
        )
        .unwrap();
        store.insert(payment, TEST_NOW_MS).unwrap();
        store.insert(gate, TEST_NOW_MS).unwrap();
        let views = store.snapshot(TEST_NOW_MS);
        assert_eq!(views.len(), 2);
        for view in &views {
            match &view.summary {
                ApprovalSummaryView::Payment { to, .. } => assert_eq!(to, &muxed),
                ApprovalSummaryView::ToolsetFirstInvokeGate {
                    destination,
                    destination_redacted,
                    ..
                } => {
                    assert_eq!(destination, &muxed);
                    assert_eq!(destination_redacted, &redact_g_strkey(&muxed));
                    let json = serde_json::to_value(&view.summary).unwrap();
                    assert_eq!(json["destination"], muxed.as_str());
                }
                other => panic!("unexpected summary {other:?}"),
            }
        }
    }

    #[test]
    fn snapshot_renders_toolset_first_invoke_gate() {
        let dir = TempDir::new().unwrap();
        let mut store = open_store(&dir);
        let entry = PendingApproval::new_toolset_first_invoke_gate_pending(
            "my-toolset".to_owned(),
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_owned(),
            "1.0.0".to_owned(),
            "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd".to_owned(),
            "sign-payment".to_owned(),
            "GAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAWHF".to_owned(),
            "XLM".to_owned(),
            0,
            1_000_000,
            uid(),
            DEFAULT_TTL_MS,
        )
        .unwrap();
        store.insert(entry, TEST_NOW_MS).unwrap();

        let views = store.snapshot(TEST_NOW_MS);
        assert_eq!(views[0].kind_name, "ToolsetFirstInvokeGate");
        assert!(!views[0].attested);
        match &views[0].summary {
            ApprovalSummaryView::ToolsetFirstInvokeGate {
                toolset_name,
                destination_redacted,
                ..
            } => {
                assert_eq!(toolset_name, "my-toolset");
                assert!(destination_redacted.contains("..."));
            }
            other => panic!("expected ToolsetFirstInvokeGate summary, got {other:?}"),
        }
    }

    #[test]
    fn snapshot_renders_trustline_clawback_opt_in() {
        let dir = TempDir::new().unwrap();
        let mut store = open_store(&dir);
        let entry = PendingApproval::new_trustline_clawback_opt_in_pending(
            TESTNET_PASSPHRASE.to_owned(),
            "USDC".to_owned(),
            TESTNET_USDC_ISSUER.to_owned(),
            uid(),
            DEFAULT_TTL_MS,
        )
        .unwrap();
        store.insert(entry, TEST_NOW_MS).unwrap();

        let views = store.snapshot(TEST_NOW_MS);
        assert_eq!(views[0].kind_name, "TrustlineClawbackOptIn");
        match &views[0].summary {
            ApprovalSummaryView::TrustlineClawbackOptIn {
                issuer_redacted, ..
            } => {
                assert!(issuer_redacted.contains("..."));
                assert!(!issuer_redacted.contains(TESTNET_USDC_ISSUER));
            }
            other => panic!("expected TrustlineClawbackOptIn summary, got {other:?}"),
        }
    }

    #[test]
    fn snapshot_renders_rejected_tombstone_with_no_summary_data() {
        let dir = TempDir::new().unwrap();
        let mut store = open_store(&dir);
        let entry = fixtures::payment_pending(
            SOURCE,
            DEST,
            "XLM",
            1_000,
            None,
            100,
            1,
            uid(),
            DEFAULT_TTL_MS,
        );
        let nonce = entry.approval_nonce.clone();
        store.insert(entry, TEST_NOW_MS).unwrap();
        store.reject(&nonce, TEST_NOW_MS, 60_000).unwrap();

        let views = store.snapshot(TEST_NOW_MS);
        assert_eq!(views[0].kind_name, "Rejected");
        assert!(!views[0].attested);
        match &views[0].summary {
            ApprovalSummaryView::Rejected { original_kind_name } => {
                assert_eq!(original_kind_name, "PaymentSimulated");
            }
            other => panic!("expected Rejected summary, got {other:?}"),
        }
    }

    #[test]
    fn a_displayed_definition_that_differs_from_the_digest_is_inconsistent() {
        let mut entry = fixtures::rule_proposal_pending();
        if let ApprovalKind::RuleProposalSimulated { definition, .. } = &mut entry.kind {
            definition.name = "replacement-rule".to_owned();
        }
        assert!(matches!(
            PendingApprovalView::from_entry(&entry, TEST_NOW_MS).summary,
            ApprovalSummaryView::Inconsistent { .. }
        ));
    }

    #[test]
    fn snapshot_renders_rule_proposal_simulated() {
        use super::super::rule_proposal::{
            ContextRuleProposalSnapshot, RuleProposalContextType, RuleProposalSigner,
        };

        let dir = TempDir::new().unwrap();
        let mut store = open_store(&dir);
        let definition = ContextRuleProposalSnapshot::new(
            RuleProposalContextType::Default,
            "spend-daily".to_owned(),
            None,
            vec![RuleProposalSigner::delegated(
                "GAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA".to_owned(),
                true,
            )],
            vec![],
            vec![0],
            false,
            false,
        );
        let entry = PendingApproval::new_rule_proposal_pending(
            "CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA".to_owned(),
            TESTNET_PASSPHRASE.to_owned(),
            "stellar:testnet".to_owned(),
            definition,
            "CallContract rule \"spend-daily\"".to_owned(),
            uid(),
            DEFAULT_TTL_MS,
        )
        .unwrap();
        store.insert(entry, TEST_NOW_MS).unwrap();

        let views = store.snapshot(TEST_NOW_MS);
        assert_eq!(views[0].kind_name, "RuleProposalSimulated");
        assert!(!views[0].attested);
        match &views[0].summary {
            ApprovalSummaryView::RuleProposal {
                smart_account_redacted,
                definition,
                proposal_sha256_hex,
                ..
            } => {
                assert!(smart_account_redacted.contains("..."));
                assert_eq!(definition.name, "spend-daily");
                assert_eq!(proposal_sha256_hex.len(), 64);
            }
            other => panic!("expected RuleProposal summary, got {other:?}"),
        }
    }

    #[test]
    fn snapshot_flags_expired_entries() {
        let dir = TempDir::new().unwrap();
        let mut store = open_store(&dir);
        let entry = fixtures::payment_pending(SOURCE, DEST, "XLM", 1_000, None, 100, 1, uid(), 1);
        let expiry = entry.expires_at_unix_ms;
        store.insert(entry, TEST_NOW_MS).unwrap();

        let views = store.snapshot(expiry);
        assert!(
            views[0].expired,
            "entry at exactly its expiry must be flagged expired"
        );

        let views_before = store.snapshot(expiry - 1);
        assert!(
            !views_before[0].expired,
            "entry one ms before expiry must not be flagged expired"
        );
    }

    #[test]
    fn summary_view_serializes_with_snake_case_kind_tag() {
        let payment = ApprovalSummaryView::Payment {
            source: "GSOURCE".to_owned(),
            to: "GAAA".to_owned(),
            to_base: None,
            amount_stroops: 1,
            asset: "XLM".to_owned(),
            dest_asset: None,
            dest_amount_stroops: None,
            memo: ClassicMemo::None,
            fee_stroops: 100,
            seq_num: 1,
            inclusion_fee_stroops: None,
            resource_fee_stroops: None,
        };
        let json = serde_json::to_value(&payment).unwrap();
        assert_eq!(json["kind"], "payment");
        assert!(json.get("dest_asset").is_none());
        assert!(json.get("dest_amount_stroops").is_none());
        assert_eq!(
            json["amount_stroops"], "1",
            "amount_stroops must serialize as a decimal string"
        );
        assert_eq!(
            json["fee_stroops"], "100",
            "fee_stroops must serialize as a decimal string"
        );

        let rejected = ApprovalSummaryView::Rejected {
            original_kind_name: "PaymentSimulated".to_owned(),
        };
        let json = serde_json::to_value(&rejected).unwrap();
        assert_eq!(json["kind"], "rejected");
        assert_eq!(json["original_kind_name"], "PaymentSimulated");
    }

    #[test]
    fn intent_views_match_their_golden_text() {
        use super::super::fixtures::intent::fixture;
        let cases = [
            (
                "pay_native_memo_none",
                r#"{"kind":"pay","destination":"GBPXXOA5N4JYPESHAADMQKBPWZWQDQ64ZV6ZL2S3LAGW4SY7NTCMWIVL","asset":"XLM","amount_stroops":"10000000","chain_id":"stellar:testnet","source":"GAQAA5L65LSYH7CQ3VTJ7F3HHLGCL3DSLAR2Y47263D56MNNGHSQSTVY","policy_digest_short":"11111111...11111111","memo":{"kind":"none"},"fee_at_most_stroops":"100"}"#,
            ),
            (
                "pay_issued_muxed_memo_text",
                r#"{"kind":"pay","destination":"MA3D5KRYM6CB7OWQ6TWYRR3Z4T7GNZLKERYNZGGA5SOAOPIFY6YQGAAAAAAAAAPCICBKU","asset":"USDC:GBBD47IF6LWK7P7MDEVSCWR7DPUWV3NY3DTQEVFL4NAT4AQH3ZLLFLA5","amount_stroops":"1","chain_id":"stellar:mainnet","source":"GAQAA5L65LSYH7CQ3VTJ7F3HHLGCL3DSLAR2Y47263D56MNNGHSQSTVY","policy_digest_short":"11111111...11111111","memo":{"kind":"text","value":"invoice 42"},"fee_at_most_stroops":"4294967295"}"#,
            ),
            (
                "create_account_memo_id",
                r#"{"kind":"create_account","destination":"GBPXXOA5N4JYPESHAADMQKBPWZWQDQ64ZV6ZL2S3LAGW4SY7NTCMWIVL","asset":"XLM","starting_balance_stroops":"15000000","chain_id":"stellar:mainnet","source":"GAQAA5L65LSYH7CQ3VTJ7F3HHLGCL3DSLAR2Y47263D56MNNGHSQSTVY","policy_digest_short":"11111111...11111111","memo":{"kind":"id","value":"18446744073709551615"},"fee_at_most_stroops":"100"}"#,
            ),
            (
                "trustline_removal_memo_hash",
                r#"{"kind":"trustline","issuer":"GA5ZSEJYB37JRC5AVCIA5MOP4RHTM335X2KGX3IHOJAPP5RE34K4KZVN","code":"USDC","limit_stroops":"0","limit":"0 stroops (removes the trustline)","chain_id":"stellar:mainnet","source":"GAQAA5L65LSYH7CQ3VTJ7F3HHLGCL3DSLAR2Y47263D56MNNGHSQSTVY","policy_digest_short":"11111111...11111111","memo":{"kind":"hash","value":[34,34,34,34,34,34,34,34,34,34,34,34,34,34,34,34,34,34,34,34,34,34,34,34,34,34,34,34,34,34,34,34]},"fee_at_most_stroops":"100"}"#,
            ),
            (
                "claim_native_memo_none",
                r#"{"kind":"claim","balance_id_strkey":"BAAAUCQKBIFAUCQKBIFAUCQKBIFAUCQKBIFAUCQKBIFAUCQKBIFAUCRKWE","asset":"XLM","amount_stroops":"5000000","claimant":"GAQAA5L65LSYH7CQ3VTJ7F3HHLGCL3DSLAR2Y47263D56MNNGHSQSTVY","chain_id":"stellar:mainnet","source":"GAQAA5L65LSYH7CQ3VTJ7F3HHLGCL3DSLAR2Y47263D56MNNGHSQSTVY","policy_digest_short":"11111111...11111111","memo":{"kind":"none"},"fee_at_most_stroops":"100"}"#,
            ),
            (
                "claim_issued_memo_text",
                r#"{"kind":"claim","balance_id_strkey":"BAAAWCYLBMFQWCYLBMFQWCYLBMFQWCYLBMFQWCYLBMFQWCYLBMFQWC4VWM","asset":"USDC:GBBD47IF6LWK7P7MDEVSCWR7DPUWV3NY3DTQEVFL4NAT4AQH3ZLLFLA5","amount_stroops":"1","claimant":"GAQAA5L65LSYH7CQ3VTJ7F3HHLGCL3DSLAR2Y47263D56MNNGHSQSTVY","chain_id":"stellar:testnet","source":"GAQAA5L65LSYH7CQ3VTJ7F3HHLGCL3DSLAR2Y47263D56MNNGHSQSTVY","policy_digest_short":"11111111...11111111","memo":{"kind":"text","value":"claim"},"fee_at_most_stroops":"100"}"#,
            ),
        ];
        for (name, expected) in cases {
            let view = IntentView::new(&fixture(name));
            let text = serde_json::to_string(&view).unwrap();
            assert_eq!(text, expected, "{name}");
            assert!(!text.contains("seq_num"));
            assert!(!text.contains("fee_stroops"));
        }
    }

    #[test]
    fn intent_view_spells_out_removal_and_unlimited() {
        use super::super::fixtures::intent::fixture;
        for (name, expected) in [
            (
                "trustline_removal_memo_hash",
                "0 stroops (removes the trustline)",
            ),
            ("trustline_unlimited_memo_return", "unlimited"),
        ] {
            let view = IntentView::new(&fixture(name));
            assert_eq!(serde_json::to_value(view).unwrap()["limit"], expected);
        }
    }

    #[test]
    fn classic_summary_views_keep_their_wire_text() {
        let entries = [
            fixtures::payment_pending(
                SOURCE,
                DEST,
                "XLM",
                2_500_000,
                Some("hello"),
                100,
                1,
                uid(),
                DEFAULT_TTL_MS,
            ),
            fixtures::trustline_pending(SOURCE, "USDC", OTHER, None, 100, 1, uid(), DEFAULT_TTL_MS),
            fixtures::trustline_pending(
                SOURCE,
                "USDC",
                OTHER,
                Some(0),
                100,
                1,
                uid(),
                DEFAULT_TTL_MS,
            ),
            fixtures::claim_pending(
                SOURCE,
                [0x0a; 32],
                Some(("XLM", 500)),
                100,
                1,
                uid(),
                DEFAULT_TTL_MS,
            ),
        ];
        let expected = [
            r#"{"kind":"payment","source":"GAQAA5L65LSYH7CQ3VTJ7F3HHLGCL3DSLAR2Y47263D56MNNGHSQSTVY","to":"GBPXXOA5N4JYPESHAADMQKBPWZWQDQ64ZV6ZL2S3LAGW4SY7NTCMWIVL","amount_stroops":"2500000","asset":"XLM","memo":{"kind":"text","value":"hello"},"fee_stroops":"100","seq_num":1}"#,
            r#"{"kind":"trustline","holder":"GAQAA5L65LSYH7CQ3VTJ7F3HHLGCL3DSLAR2Y47263D56MNNGHSQSTVY","asset_code":"USDC","asset_issuer":"GA5ZSEJYB37JRC5AVCIA5MOP4RHTM335X2KGX3IHOJAPP5RE34K4KZVN","limit_stroops":null,"fee_stroops":"100","seq_num":1,"memo":{"kind":"none"}}"#,
            r#"{"kind":"trustline","holder":"GAQAA5L65LSYH7CQ3VTJ7F3HHLGCL3DSLAR2Y47263D56MNNGHSQSTVY","asset_code":"USDC","asset_issuer":"GA5ZSEJYB37JRC5AVCIA5MOP4RHTM335X2KGX3IHOJAPP5RE34K4KZVN","limit_stroops":"0","fee_stroops":"100","seq_num":1,"memo":{"kind":"none"}}"#,
            r#"{"kind":"claim","balance_id_strkey":"BAAAUCQKBIFAUCQKBIFAUCQKBIFAUCQKBIFAUCQKBIFAUCQKBIFAUCRKWE","source":"GAQAA5L65LSYH7CQ3VTJ7F3HHLGCL3DSLAR2Y47263D56MNNGHSQSTVY","fee_stroops":"100","seq_num":1,"memo":{"kind":"none"}}"#,
        ];
        for (entry, expected) in entries.into_iter().zip(expected) {
            let dir = TempDir::new().unwrap();
            let mut store = open_store(&dir);
            store.insert(entry, TEST_NOW_MS).unwrap();
            assert_eq!(
                serde_json::to_string(&store.snapshot(TEST_NOW_MS)[0].summary).unwrap(),
                expected
            );
        }
    }

    #[test]
    fn path_payment_summary_view_encodes_stroop_fields_as_strings() {
        let payment = ApprovalSummaryView::Payment {
            source: "GSOURCE".to_owned(),
            to: "GAAA".to_owned(),
            to_base: None,
            amount_stroops: 9_007_199_254_740_993_i64, // 2^53 + 1
            asset: "XLM".to_owned(),
            dest_asset: Some("USDC:GISSUER".to_owned()),
            dest_amount_stroops: Some(9_007_199_254_740_995_i64),
            memo: ClassicMemo::None,
            fee_stroops: 100,
            seq_num: 1,
            inclusion_fee_stroops: None,
            resource_fee_stroops: None,
        };
        let json = serde_json::to_value(&payment).unwrap();
        assert_eq!(json["amount_stroops"], "9007199254740993");
        assert_eq!(json["dest_amount_stroops"], "9007199254740995");
        assert_eq!(json["dest_asset"], "USDC:GISSUER");

        let inconsistent = ApprovalSummaryView::Inconsistent {
            original_kind_name: "ClaimSimulated".to_owned(),
            reason: "the stored digest is not the digest of the stored envelope".to_owned(),
        };
        let json = serde_json::to_value(&inconsistent).unwrap();
        assert_eq!(json["kind"], "inconsistent");
        assert_eq!(json["original_kind_name"], "ClaimSimulated");
    }

    #[test]
    fn toolset_first_invoke_gate_summary_view_encodes_stroop_fields_as_strings() {
        let gate = ApprovalSummaryView::ToolsetFirstInvokeGate {
            toolset_name: "my-toolset".to_owned(),
            package_version: "1.0.0".to_owned(),
            package_shasum_short: "d".repeat(12),
            install_id: "a".repeat(32),
            capability: "sign-payment".to_owned(),
            destination: DEST.to_owned(),
            destination_redacted: "GAAAA...ZZZZZ".to_owned(),
            destination_base: None,
            asset: "XLM".to_owned(),
            amount_min_stroops: 0,
            amount_max_stroops: i64::MAX,
        };
        let json = serde_json::to_value(&gate).unwrap();
        assert_eq!(json["amount_min_stroops"], "0");
        assert_eq!(json["amount_max_stroops"], "9223372036854775807");
    }

    #[test]
    fn pending_approval_view_serializes_expected_top_level_fields() {
        let dir = TempDir::new().unwrap();
        let mut store = open_store(&dir);
        let entry = fixtures::payment_pending(
            SOURCE,
            DEST,
            "XLM",
            1_000,
            None,
            100,
            1,
            uid(),
            DEFAULT_TTL_MS,
        );
        store.insert(entry, TEST_NOW_MS).unwrap();

        let views = store.snapshot(TEST_NOW_MS);
        let json = serde_json::to_value(&views[0]).unwrap();
        assert!(json["approval_nonce"].is_string());
        assert_eq!(json["kind_name"], "PaymentSimulated");
        assert_eq!(json["expired"], false);
        assert_eq!(json["attested"], false);
        assert_eq!(json["summary"]["kind"], "payment");
        assert_eq!(json["summary"]["source"], SOURCE);
    }

    #[test]
    fn mpp_summary_is_short_lived_and_redacts_accounts() {
        let dir = TempDir::new().unwrap();
        let mut store = open_store(&dir);
        let now = crate::timefmt::now_unix_ms().unwrap();
        let payer = "GAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
        let recipient = "CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAD2KM";
        let entry = crate::approval::fixtures::bind_mpp_entry(
            PendingApproval::new_mpp_charge_pending(
                [0x11; 32],
                [0x22; 32],
                "default".to_owned(),
                "stellar:testnet".to_owned(),
                payer.to_owned(),
                "http".to_owned(),
                "merchant.example".to_owned(),
                "/checkout".to_owned(),
                "1000000".to_owned(),
                recipient.to_owned(),
                recipient.to_owned(),
                now / 1_000 + 3_600,
                1_100,
                uid(),
                DEFAULT_TTL_MS,
            )
            .unwrap(),
        );
        assert!(entry.expires_at_unix_ms <= entry.created_at_unix_ms + 5 * 60 * 1_000);
        store.insert(entry, now).unwrap();

        let view = &store.snapshot(now)[0];
        let ApprovalSummaryView::MppCharge {
            payer_redacted,
            recipient_redacted,
            amount,
            currency,
            ..
        } = &view.summary
        else {
            panic!("expected MPP summary")
        };
        assert_eq!(payer_redacted, "GAAAA...AAAAA");
        assert_eq!(recipient_redacted, "CAAAA...AD2KM");
        assert_eq!(amount, "1000000");
        assert_eq!(currency, recipient);
        let json = serde_json::to_string(view).unwrap();
        assert!(!json.contains(payer));
        assert!(!json.contains(&["11"; 32].concat()));
        assert!(!json.contains(&["22"; 32].concat()));
    }

    fn trustline_entry(limit: Option<i64>) -> PendingApproval {
        PendingApproval::new_trustline_pending(
            CHANGE_TRUST_ENVELOPE.to_owned(),
            CHANGE_TRUST_ENVELOPE.as_bytes(),
            OP_SOURCE.to_owned(),
            "USDC".to_owned(),
            ISSUER_04.to_owned(),
            limit,
            100,
            1,
            "1000".to_owned(),
            DEFAULT_TTL_MS,
        )
        .unwrap()
    }

    #[test]
    fn snapshot_renders_trustline_simulated() {
        for limit in [None, Some(0), Some(i64::MAX - 1)] {
            let mut entry = fixtures::trustline_pending(
                SOURCE,
                "USDC",
                TESTNET_USDC_ISSUER,
                limit,
                100,
                42,
                "1000".to_owned(),
                DEFAULT_TTL_MS,
            );
            entry.attestation_blob_b64 = Some("blob".to_owned());
            let view = PendingApprovalView::from_entry(&entry, TEST_NOW_MS);
            assert!(view.attested);
            assert_eq!(view.kind_name, "TrustlineSimulated");
            let json = serde_json::to_value(view).unwrap();
            assert_eq!(json["summary"]["kind"], "trustline");
            assert_eq!(json["summary"]["holder"], SOURCE);
            assert_eq!(json["summary"]["asset_issuer"], TESTNET_USDC_ISSUER);
            assert_eq!(json["summary"]["asset_code"], "USDC");
            assert_eq!(
                json["summary"]["limit_stroops"],
                serde_json::json!(limit.map(|n| n.to_string()))
            );
            assert_eq!(json["summary"]["fee_stroops"], "100");
            assert_eq!(json["summary"]["seq_num"], 42);
        }
    }

    /// The holder is the operation source, which overrides the transaction
    /// source, and the unlimited `i64::MAX` limit reads as `None`.
    #[test]
    fn trustline_snapshot_holder_is_the_operation_source() {
        let view = PendingApprovalView::from_entry(&trustline_entry(None), TEST_NOW_MS);
        assert_eq!(
            view.summary,
            ApprovalSummaryView::Trustline {
                holder: OP_SOURCE.to_owned(),
                asset_code: "USDC".to_owned(),
                asset_issuer: ISSUER_04.to_owned(),
                limit_stroops: None,
                fee_stroops: 100,
                seq_num: 1,
                memo: ClassicMemo::None,
            }
        );
    }

    /// Sets every stored `summary_*` field of a classic entry to name another
    /// transaction than its envelope holds; the digest still names the
    /// envelope.
    fn edit_stored_summary(entry: &mut PendingApproval) {
        match &mut entry.kind {
            ApprovalKind::PaymentSimulated {
                summary_to,
                summary_amount_stroops,
                summary_asset,
                summary_memo,
                summary_simulated_fee_stroops,
                summary_simulated_seq_num,
                ..
            } => {
                OTHER.clone_into(summary_to);
                *summary_amount_stroops = 1;
                "XLM".clone_into(summary_asset);
                *summary_memo = Some("refund".to_owned());
                *summary_simulated_fee_stroops = 1;
                *summary_simulated_seq_num = 1;
            }
            ApprovalKind::TrustlineSimulated {
                summary_holder,
                summary_asset_code,
                summary_asset_issuer,
                summary_limit_stroops,
                summary_simulated_fee_stroops,
                summary_simulated_seq_num,
                ..
            } => {
                OTHER.clone_into(summary_holder);
                "EURT".clone_into(summary_asset_code);
                OTHER.clone_into(summary_asset_issuer);
                *summary_limit_stroops = Some(1);
                *summary_simulated_fee_stroops = 1;
                *summary_simulated_seq_num = 1;
            }
            ApprovalKind::ClaimSimulated {
                summary_balance_id_hex72,
                summary_balance_id_strkey,
                summary_asset,
                summary_amount_stroops,
                summary_source,
                summary_simulated_fee_stroops,
                summary_simulated_seq_num,
                ..
            } => {
                let (hex72, strkey) = fixtures::balance_ids([0x0b; 32]);
                *summary_balance_id_hex72 = hex72;
                *summary_balance_id_strkey = strkey;
                *summary_asset = Some("XLM".to_owned());
                *summary_amount_stroops = Some(1);
                OTHER.clone_into(summary_source);
                *summary_simulated_fee_stroops = 1;
                *summary_simulated_seq_num = 1;
            }
            other => panic!("not a classic entry: {}", other.kind_name()),
        }
    }

    /// Every payment, trustline and claim field of the view is the
    /// envelope's, whatever the stored summary fields say.
    #[test]
    fn classic_summaries_come_from_the_envelope_not_the_stored_fields() {
        let mut payment = fixtures::payment_pending(
            SOURCE,
            DEST,
            &format!("USDC:{TESTNET_USDC_ISSUER}"),
            987_654_321,
            Some("invoice 7"),
            300,
            77,
            uid(),
            DEFAULT_TTL_MS,
        );
        edit_stored_summary(&mut payment);
        assert_eq!(
            PendingApprovalView::from_entry(&payment, TEST_NOW_MS).summary,
            ApprovalSummaryView::Payment {
                source: SOURCE.to_owned(),
                to: DEST.to_owned(),
                to_base: None,
                amount_stroops: 987_654_321,
                asset: format!("USDC:{TESTNET_USDC_ISSUER}"),
                dest_asset: None,
                dest_amount_stroops: None,
                memo: ClassicMemo::Text("invoice 7".to_owned()),
                fee_stroops: 300,
                seq_num: 77,
                inclusion_fee_stroops: None,
                resource_fee_stroops: None,
            }
        );

        let mut trustline = fixtures::trustline_pending(
            SOURCE,
            "USDC",
            TESTNET_USDC_ISSUER,
            Some(5_000_000),
            200,
            78,
            uid(),
            DEFAULT_TTL_MS,
        );
        edit_stored_summary(&mut trustline);
        assert_eq!(
            PendingApprovalView::from_entry(&trustline, TEST_NOW_MS).summary,
            ApprovalSummaryView::Trustline {
                holder: SOURCE.to_owned(),
                asset_code: "USDC".to_owned(),
                asset_issuer: TESTNET_USDC_ISSUER.to_owned(),
                limit_stroops: Some(5_000_000),
                fee_stroops: 200,
                seq_num: 78,
                memo: ClassicMemo::None,
            }
        );

        let mut claim = fixtures::claim_pending(
            SOURCE,
            [0x0a; 32],
            Some(("XLM", 500)),
            400,
            79,
            uid(),
            DEFAULT_TTL_MS,
        );
        edit_stored_summary(&mut claim);
        assert_eq!(
            PendingApprovalView::from_entry(&claim, TEST_NOW_MS).summary,
            ApprovalSummaryView::Claim {
                balance_id_strkey: fixtures::balance_ids([0x0a; 32]).1,
                source: SOURCE.to_owned(),
                fee_stroops: 400,
                seq_num: 79,
                memo: ClassicMemo::None,
            }
        );
    }

    /// An unedited entry renders the values it was created with, for every
    /// classic kind; the x402 view is pinned by
    /// `x402_view_renders_invocation_terms`.
    #[test]
    fn unedited_classic_entries_render_their_stored_values() {
        let payment = fixtures::payment_pending(
            SOURCE,
            DEST,
            "XLM",
            12_345,
            Some("thanks"),
            100,
            5,
            uid(),
            DEFAULT_TTL_MS,
        );
        let ApprovalKind::PaymentSimulated {
            summary_to,
            summary_amount_stroops,
            summary_asset,
            summary_memo,
            summary_simulated_fee_stroops,
            summary_simulated_seq_num,
            ..
        } = &payment.kind
        else {
            unreachable!()
        };
        assert_eq!(
            PendingApprovalView::from_entry(&payment, TEST_NOW_MS).summary,
            ApprovalSummaryView::Payment {
                source: SOURCE.to_owned(),
                to: summary_to.clone(),
                to_base: None,
                amount_stroops: *summary_amount_stroops,
                asset: summary_asset.clone(),
                dest_asset: None,
                dest_amount_stroops: None,
                memo: summary_memo
                    .clone()
                    .map_or(ClassicMemo::None, ClassicMemo::Text),
                fee_stroops: *summary_simulated_fee_stroops,
                seq_num: *summary_simulated_seq_num,
                inclusion_fee_stroops: None,
                resource_fee_stroops: None,
            }
        );

        let trustline = fixtures::trustline_pending(
            SOURCE,
            "USDC",
            TESTNET_USDC_ISSUER,
            None,
            100,
            6,
            uid(),
            DEFAULT_TTL_MS,
        );
        let ApprovalKind::TrustlineSimulated {
            summary_holder,
            summary_asset_code,
            summary_asset_issuer,
            summary_limit_stroops,
            summary_simulated_fee_stroops,
            summary_simulated_seq_num,
            ..
        } = &trustline.kind
        else {
            unreachable!()
        };
        assert_eq!(
            PendingApprovalView::from_entry(&trustline, TEST_NOW_MS).summary,
            ApprovalSummaryView::Trustline {
                holder: summary_holder.clone(),
                asset_code: summary_asset_code.clone(),
                asset_issuer: summary_asset_issuer.clone(),
                limit_stroops: *summary_limit_stroops,
                fee_stroops: *summary_simulated_fee_stroops,
                seq_num: *summary_simulated_seq_num,
                memo: ClassicMemo::None,
            }
        );

        let claim =
            fixtures::claim_pending(SOURCE, [0x0c; 32], None, 100, 7, uid(), DEFAULT_TTL_MS);
        let ApprovalKind::ClaimSimulated {
            summary_balance_id_strkey,
            summary_source,
            summary_simulated_fee_stroops,
            summary_simulated_seq_num,
            ..
        } = &claim.kind
        else {
            unreachable!()
        };
        assert_eq!(
            PendingApprovalView::from_entry(&claim, TEST_NOW_MS).summary,
            ApprovalSummaryView::Claim {
                balance_id_strkey: summary_balance_id_strkey.clone(),
                source: summary_source.clone(),
                fee_stroops: *summary_simulated_fee_stroops,
                seq_num: *summary_simulated_seq_num,
                memo: ClassicMemo::None,
            }
        );
    }

    /// An envelope that is not the one the stored digest names, and an
    /// envelope that does not decode, both render as inconsistent.
    #[test]
    fn inconsistent_classic_entries_render_as_inconsistent() {
        let mut swapped =
            fixtures::payment_pending(SOURCE, DEST, "XLM", 1_000, None, 100, 1, uid(), 60_000);
        let other = fixtures::payment_envelope(SOURCE, OTHER, "XLM", 9_000, None, 100, 1);
        let ApprovalKind::PaymentSimulated {
            envelope_xdr_b64, ..
        } = &mut swapped.kind
        else {
            unreachable!()
        };
        *envelope_xdr_b64 = other;
        let view = PendingApprovalView::from_entry(&swapped, TEST_NOW_MS);
        let ApprovalSummaryView::Inconsistent {
            original_kind_name,
            reason,
        } = &view.summary
        else {
            panic!("{:?}", view.summary)
        };
        assert_eq!(original_kind_name, "PaymentSimulated");
        assert!(reason.contains("stored digest"), "{reason}");
        let json = serde_json::to_string(&view).unwrap();
        assert!(!json.contains(OTHER), "{json}");
        assert!(!json.contains(DEST), "{json}");

        let undecodable = PendingApproval::new_trustline_pending(
            "AAAA".to_owned(),
            b"AAAA",
            SOURCE.to_owned(),
            "USDC".to_owned(),
            TESTNET_USDC_ISSUER.to_owned(),
            None,
            100,
            1,
            uid(),
            DEFAULT_TTL_MS,
        )
        .unwrap();
        let ApprovalSummaryView::Inconsistent {
            original_kind_name,
            reason,
        } = PendingApprovalView::from_entry(&undecodable, TEST_NOW_MS).summary
        else {
            panic!("undecodable envelope")
        };
        assert_eq!(original_kind_name, "TrustlineSimulated");
        assert!(reason.contains("does not decode"), "{reason}");

        // A claim entry whose envelope holds a payment.
        let payment_envelope = fixtures::payment_envelope(SOURCE, DEST, "XLM", 1, None, 100, 1);
        let (hex72, strkey) = fixtures::balance_ids([1; 32]);
        let wrong_operation = PendingApproval::new_claim_pending_unvalued(
            payment_envelope.clone(),
            payment_envelope.as_bytes(),
            hex72,
            strkey,
            SOURCE.to_owned(),
            100,
            1,
            uid(),
            DEFAULT_TTL_MS,
        )
        .unwrap();
        assert!(matches!(
            PendingApprovalView::from_entry(&wrong_operation, TEST_NOW_MS).summary,
            ApprovalSummaryView::Inconsistent { .. }
        ));
    }

    /// A toolset request whose stored `destination` has a bad checksum
    /// renders as inconsistent and refuses with `approval.entry_inconsistent`.
    /// A payment whose stored `summary_to` has a bad checksum shows the
    /// envelope's destination and refuses its use with the same code.
    #[test]
    fn malformed_consent_terms_render_escaped() {
        const M_MAX: &str = "MDK5LVOV2XK5LVOV2XK5LVOV2XK5LVOV2XK5LVOV2XK5LVOV2XK5L7777777777774ZMO";
        let bad_m = format!("{}A", &M_MAX[..M_MAX.len() - 1]);
        let mut gate = PendingApproval::new_toolset_first_invoke_gate_pending(
            "pay-tools".to_owned(),
            "a".repeat(32),
            "1.0.0".to_owned(),
            "d".repeat(64),
            "sign-payment".to_owned(),
            M_MAX.to_owned(),
            "XLM".to_owned(),
            0,
            10,
            process_uid_for_attestation().unwrap(),
            DEFAULT_TTL_MS,
        )
        .unwrap();
        if let ApprovalKind::ToolsetFirstInvokeGate { destination, .. } = &mut gate.kind {
            destination.clone_from(&bad_m);
        }
        assert_eq!(
            super::super::toolset_grant::verify_toolset_gate_entry_terms(&gate.kind)
                .unwrap_err()
                .code(),
            "approval.entry_inconsistent"
        );
        let view = PendingApprovalView::from_entry(&gate, TEST_NOW_MS);
        assert!(
            matches!(view.summary, ApprovalSummaryView::Inconsistent { .. }),
            "{:?}",
            view.summary
        );
        assert!(!serde_json::to_string(&view).unwrap().contains(&bad_m));

        let mut payment = fixtures::payment_pending(
            SOURCE,
            M_MAX,
            "XLM",
            1_000,
            None,
            100,
            1,
            process_uid_for_attestation().unwrap(),
            60_000,
        );
        if let ApprovalKind::PaymentSimulated { summary_to, .. } = &mut payment.kind {
            summary_to.clone_from(&bad_m);
        }
        let ApprovalSummaryView::Payment { to, .. } =
            PendingApprovalView::from_entry(&payment, TEST_NOW_MS).summary
        else {
            panic!("a payment view")
        };
        assert_eq!(to, M_MAX);
        assert_eq!(
            super::super::verify_stored_destination(&payment.kind)
                .unwrap_err()
                .code(),
            "approval.entry_inconsistent"
        );
    }

    /// A path payment shows both legs, an account creation its starting
    /// balance, and a muxed destination its M-strkey.
    #[test]
    fn payment_views_show_path_payments_account_creation_and_muxed_destinations() {
        use stellar_xdr::{
            CreateAccountOp, Memo, MuxedAccount, MuxedAccountMed25519, OperationBody,
            PathPaymentStrictSendOp, Uint256,
        };
        let key = |g: &str| {
            stellar_strkey::ed25519::PublicKey::from_string(g)
                .unwrap()
                .0
        };
        let pending = |envelope: String| {
            PendingApproval::new_payment_pending(
                envelope.clone(),
                envelope.as_bytes(),
                DEST.to_owned(),
                1,
                "XLM".to_owned(),
                None,
                100,
                3,
                uid(),
                DEFAULT_TTL_MS,
            )
            .unwrap()
        };

        let path = fixtures::envelope(
            SOURCE,
            OperationBody::PathPaymentStrictSend(PathPaymentStrictSendOp {
                send_asset: stellar_xdr::Asset::Native,
                send_amount: 50_000_000,
                destination: MuxedAccount::Ed25519(Uint256(key(DEST))),
                dest_asset: stellar_xdr::Asset::Native,
                dest_min: 49_000_000,
                path: vec![].try_into().unwrap(),
            }),
            Memo::Id(42),
            100,
            3,
        );
        let ApprovalSummaryView::Payment {
            amount_stroops,
            dest_asset,
            dest_amount_stroops,
            memo,
            ..
        } = PendingApprovalView::from_entry(&pending(path), TEST_NOW_MS).summary
        else {
            panic!("path payment")
        };
        assert_eq!(amount_stroops, 50_000_000);
        assert_eq!(dest_asset.as_deref(), Some("XLM"));
        assert_eq!(dest_amount_stroops, Some(49_000_000));
        assert_eq!(memo, ClassicMemo::Id(42));

        let create = fixtures::envelope(
            SOURCE,
            OperationBody::CreateAccount(CreateAccountOp {
                destination: stellar_xdr::AccountId(stellar_xdr::PublicKey::PublicKeyTypeEd25519(
                    Uint256(key(OTHER)),
                )),
                starting_balance: 20_000_000,
            }),
            Memo::None,
            100,
            3,
        );
        let ApprovalSummaryView::Payment {
            to,
            amount_stroops,
            asset,
            memo,
            ..
        } = PendingApprovalView::from_entry(&pending(create), TEST_NOW_MS).summary
        else {
            panic!("account creation")
        };
        assert_eq!(
            (to.as_str(), amount_stroops, asset.as_str()),
            (OTHER, 20_000_000, "XLM")
        );
        assert_eq!(memo, ClassicMemo::None);

        let muxed = fixtures::envelope(
            SOURCE,
            OperationBody::Payment(stellar_xdr::PaymentOp {
                destination: MuxedAccount::MuxedEd25519(MuxedAccountMed25519 {
                    id: 7,
                    ed25519: Uint256(key(DEST)),
                }),
                asset: stellar_xdr::Asset::Native,
                amount: 1,
            }),
            Memo::None,
            100,
            3,
        );
        let ApprovalSummaryView::Payment { to, .. } =
            PendingApprovalView::from_entry(&pending(muxed), TEST_NOW_MS).summary
        else {
            panic!("muxed payment")
        };
        assert!(to.starts_with('M'), "{to}");
        assert_eq!(
            to,
            stellar_strkey::ed25519::MuxedAccount {
                ed25519: key(DEST),
                id: 7
            }
            .to_string()
            .to_string()
        );
    }

    #[test]
    fn x402_view_renders_invocation_terms() {
        use stellar_xdr::{
            AccountId, ContractId, Hash, InvokeContractArgs, PublicKey, ScAddress, ScVal,
            SorobanAuthorizedFunction, SorobanAuthorizedInvocation, Uint256, WriteXdr as _,
        };
        let account = |byte| {
            ScVal::Address(ScAddress::Account(AccountId(
                PublicKey::PublicKeyTypeEd25519(Uint256([byte; 32])),
            )))
        };
        let root = |function: &str| SorobanAuthorizedInvocation {
            function: SorobanAuthorizedFunction::ContractFn(InvokeContractArgs {
                contract_address: ScAddress::Contract(ContractId(Hash([7; 32]))),
                function_name: function.try_into().unwrap(),
                args: vec![account(4), account(5), ScVal::from(1_234_i128)]
                    .try_into()
                    .unwrap(),
            }),
            sub_invocations: vec![].try_into().unwrap(),
        };
        let mut entry = PendingApproval::new_x402_pending(
            &[1; 32],
            &root("transfer"),
            Some("merchant.example.invalid".into()),
            "1000".into(),
            DEFAULT_TTL_MS,
        )
        .unwrap();
        let ApprovalKind::X402Payment {
            payee,
            amount,
            asset,
            ..
        } = &mut entry.kind
        else {
            unreachable!()
        };
        "stored-payee".clone_into(payee);
        "999".clone_into(amount);
        "stored-asset".clone_into(asset);
        let ApprovalSummaryView::X402Payment {
            payee,
            amount,
            asset,
            home_domain,
        } = PendingApprovalView::from_entry(&entry, TEST_NOW_MS).summary
        else {
            panic!("x402")
        };
        assert_eq!(
            payee,
            Some(
                stellar_strkey::ed25519::PublicKey([5; 32])
                    .to_string()
                    .to_string()
            )
        );
        assert_eq!(amount.as_deref(), Some("1234"));
        assert_eq!(
            asset,
            Some(stellar_strkey::Contract([7; 32]).to_string().to_string())
        );
        assert_eq!(home_domain.as_deref(), Some("merchant.example.invalid"));

        let ApprovalKind::X402Payment {
            root_invocation_xdr,
            ..
        } = &mut entry.kind
        else {
            unreachable!()
        };
        *root_invocation_xdr = root("approve")
            .to_xdr_base64(stellar_xdr::Limits::none())
            .unwrap();
        let ApprovalSummaryView::X402Payment {
            payee,
            amount,
            asset,
            ..
        } = PendingApprovalView::from_entry(&entry, TEST_NOW_MS).summary
        else {
            panic!("x402")
        };
        assert_eq!((payee, amount, asset), (None, None, None));
    }

    #[test]
    fn muxed_destinations_keep_their_full_view() {
        use stellar_agent_test_support::xdr_fixtures::{
            destination_transfer, muxed_contract_address,
        };
        for destination in [
            muxed_contract_address(),
            stellar_xdr::ScAddress::MuxedAccount(stellar_xdr::MuxedEd25519Account {
                id: 7,
                ed25519: stellar_xdr::Uint256([1; 32]),
            }),
        ] {
            let entry = PendingApproval::new_x402_pending(
                &[1; 32],
                &destination_transfer(destination.clone()),
                None,
                "1000".into(),
                DEFAULT_TTL_MS,
            )
            .unwrap();
            let ApprovalSummaryView::X402Payment { payee, .. } =
                PendingApprovalView::from_entry(&entry, TEST_NOW_MS).summary
            else {
                panic!("payment");
            };
            assert_eq!(payee, Some(destination.to_string()));
        }
    }

    #[test]
    fn mpp_view_checks_every_fingerprinted_term_and_the_binding_digests() {
        // Transport, authority and target enter the fingerprint only through
        // the context digest; the MPP commit compares them with the prepared
        // request context.
        for field in [
            "profile",
            "chain",
            "payer",
            "amount",
            "currency",
            "recipient",
            "expiry",
            "context_digest",
            "challenge_digest",
            "passphrase_hash",
            "missing_digests",
        ] {
            let mut entry = fixtures::mpp_pending();
            if let ApprovalKind::MppChargeSimulated {
                profile,
                chain_id,
                payer,
                amount,
                currency,
                recipient,
                challenge_expires_at_unix,
                authorization_context,
                ..
            } = &mut entry.kind
            {
                match field {
                    "profile" => profile.push('x'),
                    "chain" => chain_id.push('x'),
                    "payer" => payer.push('x'),
                    "amount" => amount.push('0'),
                    "currency" => currency.push('x'),
                    "recipient" => recipient.push('x'),
                    "expiry" => *challenge_expires_at_unix += 1,
                    "context_digest" => {
                        authorization_context.as_mut().unwrap().context_digest[0] ^= 1;
                    }
                    "challenge_digest" => {
                        authorization_context.as_mut().unwrap().challenge_digest[0] ^= 1;
                    }
                    "passphrase_hash" => {
                        authorization_context
                            .as_mut()
                            .unwrap()
                            .network_passphrase_hash[0] ^= 1;
                    }
                    "missing_digests" => *authorization_context = None,
                    _ => unreachable!(),
                }
            }
            assert!(
                matches!(
                    PendingApprovalView::from_entry(&entry, entry.created_at_unix_ms).summary,
                    ApprovalSummaryView::Inconsistent { .. }
                ),
                "{field}"
            );
        }
    }

    /// Stores a toolset gate request, removes the lines of the `missing` fields
    /// from the stored record, and asserts that the reloaded entry keeps its
    /// kind and renders as inconsistent.
    fn assert_gate_request_without_fields_is_inconsistent(missing: &[&str]) {
        use crate::approval::process_uid_for_attestation;
        let dir = TempDir::new().unwrap();
        let entry = PendingApproval::new_toolset_first_invoke_gate_pending(
            "my-toolset".to_owned(),
            "a".repeat(32),
            "1.0.0".to_owned(),
            "d".repeat(64),
            "sign-payment".to_owned(),
            "GAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAWHF".to_owned(),
            "XLM".to_owned(),
            0,
            1_000_000,
            process_uid_for_attestation().unwrap(),
            DEFAULT_TTL_MS,
        )
        .unwrap();
        let nonce = entry.approval_nonce.clone();
        let path = dir.path().join("legacy.toml");
        let now = crate::timefmt::now_unix_ms().unwrap();
        {
            let mut store = PendingApprovalStore::open(path.clone()).unwrap();
            store.insert(entry, now).unwrap();
        }
        let raw = std::fs::read_to_string(&path).unwrap();
        let raw = raw
            .lines()
            .filter(|line| {
                !missing
                    .iter()
                    .any(|prefix| line.trim_start().starts_with(prefix))
            })
            .collect::<Vec<_>>()
            .join("\n");
        std::fs::write(&path, raw).unwrap();
        let store = PendingApprovalStore::open(path).unwrap();
        assert_eq!(
            store.get(&nonce).unwrap().kind.kind_name(),
            "ToolsetFirstInvokeGate"
        );
        assert!(matches!(
            store.snapshot(now)[0].summary,
            ApprovalSummaryView::Inconsistent { .. }
        ));
    }

    #[test]
    fn a_gate_request_without_any_installation_term_is_inconsistent() {
        assert_gate_request_without_fields_is_inconsistent(&[
            "install_id =",
            "package_version =",
            "package_shasum =",
        ]);
    }

    #[test]
    fn a_gate_request_without_an_install_identity_is_inconsistent() {
        assert_gate_request_without_fields_is_inconsistent(&["install_id ="]);
    }

    #[test]
    fn a_gate_request_without_a_package_version_is_inconsistent() {
        assert_gate_request_without_fields_is_inconsistent(&["package_version ="]);
    }

    #[test]
    fn a_gate_request_without_a_package_shasum_is_inconsistent() {
        assert_gate_request_without_fields_is_inconsistent(&["package_shasum ="]);
    }
}
