//! Errors from checked authorization checks and ledger transitions.
//!
//! The [WalletError conversion](enum.CheckedAuthorizationError.html#impl-From%3CMainnetAuthorizationError%3E-for-WalletError)
//! defines their public error codes.

use stellar_agent_core::error::{NetworkError, WalletError};

/// One precondition a protected authorization check or ledger transition found
/// broken.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum CheckedPrecondition {
    /// The profile name was not selected by a flag.
    NameSourceNotFlag,
    /// The default profile cannot authorize protected writes.
    DefaultProfile,
    /// An endpoint override is forbidden.
    EndpointFlagRefused,
    /// The stored owner coordinate derives another profile name.
    DerivedNameMismatch,
    /// The merged chain, protection, endpoints or credential bindings differ
    /// from disk, or the merged passphrase is not canonical for its chain.
    DiskViewMismatch,
    /// The authorization clock is unavailable.
    ClockUnavailable,
    /// The signed policy lacks a protected body or loader-checked protected scope.
    ProtectedPolicyMismatch,
    /// The enablement names another policy sequence.
    EnablementSequenceMismatch,
    /// The endpoint identity cannot be established.
    EndpointUnavailable,
    /// The endpoint protocol is unsupported.
    EndpointProtocolUnsupported,
    /// The endpoint does not report the checked context's protected network.
    EndpointNetworkMismatch,
    /// The context, stored primary URL, enablement or signed primary host differs.
    EnablementHostMismatch,
    /// Fee bump resolution is forbidden.
    FeeBumpRefused,
    /// The envelope has an unsupported shape.
    EnvelopeShape,
    /// The envelope already carries signatures.
    EnvelopePreSigned,
    /// The classic envelope has no valid zero-minimum time bound.
    DeadlineMissing,
    /// The classic envelope's deadline has elapsed.
    DeadlineElapsed,
    /// The classic envelope's deadline exceeds the authorization ceiling.
    DeadlineTooFar,
    /// The classic envelope's deadline lies within the send margin: too
    /// little time remains for a send before it. A fresh simulation builds an
    /// envelope with a new deadline.
    DeadlineWithinMargin,
    /// The envelope fee exceeds its effective cap.
    FeeAboveCap,
    /// The source account cannot be read.
    AccountUnavailable,
    /// Policy evaluation or sizing failed.
    PolicyEvaluationFailed,
    /// No threshold applies to the asset under the profile's actual chain
    /// and protection requirements, including its signed threshold table.
    WitnessThresholdMissing,
    /// The profile has no oracle.
    WitnessOracleMissing,
    /// The required cross-check witness is absent.
    WitnessRequired,
    /// The witness shares the primary endpoint host.
    WitnessSameHost,
    /// The oracle lacks the required profile or owner-signed host binding.
    WitnessOracleUnbound,
    /// The approval names another profile.
    ApprovalProfileMismatch,
    /// The approval names another chain.
    ApprovalChainMismatch,
    /// The approval names another subject.
    ApprovalSubjectMismatch,
    /// The approval has another kind.
    ApprovalKindMismatch,
    /// The approval has expired.
    ApprovalExpired,
    /// The durable approval is revoked.
    ApprovalRevoked,
    /// The approval has no durable record.
    ApprovalNotFound,
    /// The approval and retained consent name different presence receipts.
    ApprovalReceiptMismatch,
    /// The durable approval has no consent.
    ApprovalConsentMissing,
    /// The approval lifetime exceeds the governing rule.
    ApprovalTtlExceedsRule,
    /// The approval was consented under another owner-signed policy than
    /// the one this authorization is minted under.
    ApprovalPolicyMismatch,
    /// The audit lease names another profile.
    AuditProfileMismatch,
    /// Audit readiness is older than 120 seconds or dated after resolution.
    AuditStale,
    /// The signer coordinate differs from the stored profile.
    SignerCoordinateMismatch,
    /// The authorization store is unavailable.
    StoreUnavailable,
    /// The intent has an unsupported invocation shape.
    IntentShape,
    /// The endpoint protocol does not support the intent's muxed contract payee.
    IntentPayeeProtocolUnsupported,
    /// The intent names another network.
    IntentNetworkMismatch,
    /// The intent payer differs from the signer.
    IntentPayerMismatch,
    /// The final envelope does not derive from the consumed intent.
    DerivationMismatch,
    /// The final envelope carries different authorization entries.
    AuthEntriesMismatch,

    /// The profile differs.
    ProfileMismatch,
    /// A chain is not mainnet.
    ChainNotMainnet,
    /// The chains differ.
    ChainMismatch,
    /// The consuming verb differs.
    ConsumerMismatch,
    /// The signer's public key differs.
    SignerKeyMismatch,
    /// The signer's role differs.
    SignerRoleMismatch,
    /// An endpoint binding is present on one side only.
    EndpointPresence,
    /// The endpoint authority differs.
    EndpointAuthority,
    /// The endpoint's client differs.
    EndpointClient,
    /// The policy sequence differs.
    PolicySequence,
    /// The policy digest differs.
    PolicyDigest,
    /// The enablement nonce, oracle, fee cap, lifetime or thresholds differ.
    EnablementMismatch,
    /// The approval nonce differs.
    ApprovalNonce,
    /// The approval expiry differs.
    ApprovalExpiry,
    /// The window reservation differs, or is present on one side only.
    ReservationMismatch,
    /// The witness subject differs, or is present on one side only.
    WitnessSubject,
    /// The audit log path digest differs.
    AuditLogPath,
    /// The writer's keyring provenance or active path changed.
    AuditProvenance,
    /// The active audit segment differs from the recorded segment.
    AuditSegment,
    /// The audit log holds fewer anchored entries than the authorization
    /// recorded.
    AuditCount,
    /// The time precedes the authorization's issue time or the approval's creation time.
    NotYetValid,
    /// The authorization has expired.
    Expired,
    /// The lifetime is zero, overflows, or the approval has already expired.
    LifetimeInvalid,
    /// The unsigned envelope digest differs.
    UnsignedEnvelope,
    /// The transaction hash differs.
    TxHash,
    /// The source account differs.
    SourceAccount,
    /// The sequence number differs.
    Sequence,
    /// The Soroban intent digest differs.
    IntentDigest,
    /// The authorization entry's nonce differs from the bound one.
    EntryNonce,
    /// The authorization entry's signature expiration ledger differs from
    /// the bound one.
    EntryExpiration,
    /// A type 10 Soroban preimage, or the credentials of the final
    /// authorization entry a submission derives from, are bound to another
    /// address than the account of the authorization's signer.
    PreimageAddress,
    /// The parent intent record differs or does not qualify.
    IntentRecordMismatch,
    /// The canonical slot or the candidate envelope differs from the intent.
    IntentMismatch,
    /// A field of the candidate envelope, the ledger state the resolver
    /// rereads for it, or the intent digest the mint carries differs from the
    /// operation's stored canonical intent. The reread state is a claim's
    /// claimable balance: its asset or amount differs, or the entry is gone.
    IntentDivergence,
    /// The predecessor differs from the operation's latest attempt.
    PredecessorMismatch,
    /// The final envelope digest differs.
    FinalEnvelope,
    /// The root invocation digest differs.
    RootInvocation,
    /// The inner transaction hash differs.
    InnerTxHash,
    /// No outer transaction hash is bound.
    OuterTxHashAbsent,
    /// The outer transaction hash differs.
    OuterTxHash,
    /// The fee source differs.
    FeeSource,
    /// The bound fee differs.
    MaxFee,
    /// The message's home domain differs.
    MessageHomeDomain,
    /// The message's web authentication domain differs.
    MessageWebAuthDomain,
    /// The message's server key differs.
    MessageServerKey,
    /// The message content digest differs.
    MessageContent,
    /// The domain differs.
    DomainMismatch,
    /// The bound domain facts differ, or the consumption binding does not
    /// fit the domain.
    BindingMismatch,
    /// The content digest differs.
    ContentDigest,
    /// The holds digest differs.
    EntriesDigest,
    /// The aggregate bindings digest differs.
    BindingsDigest,
    /// The domain carries holds it must not, or lacks ones it needs.
    HoldsMismatch,
    /// An open authorization already names this domain and content.
    DuplicateOpen,
    /// The profile already holds the most open authorizations it may.
    TooManyOpen,
    /// A record within retention already carries the approval nonce.
    ApprovalNonceReused,
    /// No policy pin is recorded.
    PolicyPinAbsent,
    /// The recorded policy pin is malformed.
    PolicyPinMalformed,
    /// The recorded policy pin differs from the authorization's policy.
    PolicyPinMismatch,
    /// No authorization has the identity.
    UnknownAuthorization,
    /// The authorization is used, expired, or invalidated.
    NotOpen,
    /// The audit anchor does not cover the log's tip.
    AuditNotAnchored,
    /// A signature does not verify under the bound signer's key.
    SignatureInvalid,
    /// A message receipt's bound content digest or ephemeral key differs
    /// from the message about to be signed.
    MessageUseMismatch,
    /// A SEP-10 challenge's client account is not the ephemeral account
    /// that signs it.
    MessageClientAccount,
    /// Under policy authority, the resolver's own evaluation did not allow
    /// the action: an approval requirement or a denial needs an approval.
    FreshDecisionRequiresApproval,
    /// A policy authority's scope does not cover the message: it is not an
    /// authenticated x402 scope, or names another home domain.
    AuthorityScopeMismatch,
    /// The authority a transition presents differs from the one the record
    /// was minted under: another variant, another approval, or another
    /// policy authority.
    AuthorityMismatch,
    /// A toolset restriction is presented to another consumer than the MCP
    /// payment commit, or for another action than `stellar_pay_commit`.
    ToolsetRestrictionConsumer,
    /// A toolset restriction's profile, chain, destination, asset, or amount
    /// differs from the resolution's context or authoritative payment.
    ToolsetRestrictionMismatch,
    /// The restricting toolset grant's original end has passed.
    ToolsetGrantExpired,
    /// The supplied store path differs from the authorization's bound claim store.
    StoreMismatch,
}

impl CheckedPrecondition {
    /// The stable snake-case label the operator's log names.
    #[must_use]
    pub fn label(self) -> &'static str {
        match self {
            Self::NameSourceNotFlag => "name_source_not_flag",
            Self::DefaultProfile => "default_profile",
            Self::EndpointFlagRefused => "endpoint_flag_refused",
            Self::DerivedNameMismatch => "derived_name_mismatch",
            Self::DiskViewMismatch => "disk_view_mismatch",
            Self::ClockUnavailable => "clock_unavailable",
            Self::ProtectedPolicyMismatch => "protected_policy_mismatch",
            Self::EnablementSequenceMismatch => "enablement_sequence_mismatch",
            Self::EndpointUnavailable => "endpoint_unavailable",
            Self::EndpointProtocolUnsupported => "endpoint_protocol_unsupported",
            Self::EndpointNetworkMismatch => "endpoint_network_mismatch",
            Self::EnablementHostMismatch => "enablement_host_mismatch",
            Self::FeeBumpRefused => "fee_bump_refused",
            Self::EnvelopeShape => "envelope_shape",
            Self::EnvelopePreSigned => "envelope_pre_signed",
            Self::DeadlineMissing => "deadline_missing",
            Self::DeadlineElapsed => "deadline_elapsed",
            Self::DeadlineTooFar => "deadline_too_far",
            Self::DeadlineWithinMargin => "deadline_within_margin",
            Self::FeeAboveCap => "fee_above_cap",
            Self::AccountUnavailable => "account_unavailable",
            Self::PolicyEvaluationFailed => "policy_evaluation_failed",
            Self::WitnessThresholdMissing => "witness_threshold_missing",
            Self::WitnessOracleMissing => "witness_oracle_missing",
            Self::WitnessRequired => "witness_required",
            Self::WitnessSameHost => "witness_same_host",
            Self::WitnessOracleUnbound => "witness_oracle_unbound",
            Self::ApprovalProfileMismatch => "approval_profile_mismatch",
            Self::ApprovalChainMismatch => "approval_chain_mismatch",
            Self::ApprovalSubjectMismatch => "approval_subject_mismatch",
            Self::ApprovalKindMismatch => "approval_kind_mismatch",
            Self::ApprovalExpired => "approval_expired",
            Self::ApprovalRevoked => "approval_revoked",
            Self::ApprovalNotFound => "approval_not_found",
            Self::ApprovalReceiptMismatch => "approval_receipt_mismatch",
            Self::ApprovalConsentMissing => "approval_consent_missing",
            Self::ApprovalTtlExceedsRule => "approval_ttl_exceeds_rule",
            Self::ApprovalPolicyMismatch => "approval_policy_mismatch",
            Self::AuditProfileMismatch => "audit_profile_mismatch",
            Self::AuditStale => "audit_stale",
            Self::SignerCoordinateMismatch => "signer_coordinate_mismatch",
            Self::StoreUnavailable => "store_unavailable",
            Self::IntentShape => "intent_shape",
            Self::IntentPayeeProtocolUnsupported => "intent_payee_protocol_unsupported",
            Self::IntentNetworkMismatch => "intent_network_mismatch",
            Self::IntentPayerMismatch => "intent_payer_mismatch",
            Self::DerivationMismatch => "derivation_mismatch",
            Self::AuthEntriesMismatch => "auth_entries_mismatch",

            Self::ProfileMismatch => "profile_mismatch",
            Self::ChainNotMainnet => "chain_not_mainnet",
            Self::ChainMismatch => "chain_mismatch",
            Self::ConsumerMismatch => "consumer_mismatch",
            Self::SignerKeyMismatch => "signer_key_mismatch",
            Self::SignerRoleMismatch => "signer_role_mismatch",
            Self::EndpointPresence => "endpoint_presence",
            Self::EndpointAuthority => "endpoint_authority",
            Self::EndpointClient => "endpoint_client",
            Self::PolicySequence => "policy_sequence",
            Self::PolicyDigest => "policy_digest",
            Self::EnablementMismatch => "enablement_mismatch",
            Self::ApprovalNonce => "approval_nonce",
            Self::ApprovalExpiry => "approval_expiry",
            Self::ReservationMismatch => "reservation_mismatch",
            Self::WitnessSubject => "witness_subject",
            Self::AuditLogPath => "audit_log_path",
            Self::AuditProvenance => "audit_provenance",
            Self::AuditSegment => "audit_segment",
            Self::AuditCount => "audit_count",
            Self::NotYetValid => "not_yet_valid",
            Self::Expired => "expired",
            Self::LifetimeInvalid => "lifetime_invalid",
            Self::UnsignedEnvelope => "unsigned_envelope",
            Self::TxHash => "tx_hash",
            Self::SourceAccount => "source_account",
            Self::Sequence => "sequence",
            Self::IntentDigest => "intent_digest",
            Self::EntryNonce => "entry_nonce",
            Self::EntryExpiration => "entry_expiration",
            Self::PreimageAddress => "preimage_address",
            Self::IntentRecordMismatch => "intent_record_mismatch",
            Self::IntentMismatch => "intent_mismatch",
            Self::IntentDivergence => "intent_divergence",
            Self::PredecessorMismatch => "predecessor_mismatch",
            Self::FinalEnvelope => "final_envelope",
            Self::RootInvocation => "root_invocation",
            Self::InnerTxHash => "inner_tx_hash",
            Self::OuterTxHashAbsent => "outer_tx_hash_absent",
            Self::OuterTxHash => "outer_tx_hash",
            Self::FeeSource => "fee_source",
            Self::MaxFee => "max_fee",
            Self::MessageHomeDomain => "message_home_domain",
            Self::MessageWebAuthDomain => "message_web_auth_domain",
            Self::MessageServerKey => "message_server_key",
            Self::MessageContent => "message_content",
            Self::DomainMismatch => "domain_mismatch",
            Self::BindingMismatch => "binding_mismatch",
            Self::ContentDigest => "content_digest",
            Self::EntriesDigest => "entries_digest",
            Self::BindingsDigest => "bindings_digest",
            Self::HoldsMismatch => "holds_mismatch",
            Self::DuplicateOpen => "duplicate_open",
            Self::TooManyOpen => "too_many_open",
            Self::ApprovalNonceReused => "approval_nonce_reused",
            Self::PolicyPinAbsent => "policy_pin_absent",
            Self::PolicyPinMalformed => "policy_pin_malformed",
            Self::PolicyPinMismatch => "policy_pin_mismatch",
            Self::UnknownAuthorization => "unknown_authorization",
            Self::NotOpen => "not_open",
            Self::AuditNotAnchored => "audit_not_anchored",
            Self::SignatureInvalid => "signature_invalid",
            Self::MessageUseMismatch => "message_use_mismatch",
            Self::MessageClientAccount => "message_client_account",
            Self::FreshDecisionRequiresApproval => "fresh_decision_requires_approval",
            Self::AuthorityScopeMismatch => "authority_scope_mismatch",
            Self::AuthorityMismatch => "authority_mismatch",
            Self::ToolsetRestrictionConsumer => "toolset_restriction_consumer",
            Self::ToolsetRestrictionMismatch => "toolset_restriction_mismatch",
            Self::ToolsetGrantExpired => "toolset_grant_expired",
            Self::StoreMismatch => "store_mismatch",
        }
    }
}

impl std::fmt::Display for CheckedPrecondition {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.label())
    }
}

/// A refusal of a protected authorization.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum CheckedAuthorizationError {
    /// An unresolved transaction owns the requested source and sequence.
    #[error("an unresolved transaction owns this source and sequence")]
    DuplicateSequence {
        /// The blocking owner's transaction hash.
        tx_hash: [u8; 32],
    },
    /// The policy denies evaluation or admission.
    #[error("protected policy denied")]
    PolicyDenied(Box<stellar_agent_core::policy::DenyReason>),
    /// This build has no mainnet writes.
    #[error("this build has no mainnet writes")]
    FeatureDisabled,
    /// A precondition does not hold.
    #[error("authorization refused: {0}")]
    Refused(CheckedPrecondition),
    /// The durable total-budget accounting refuses the authorization's holds.
    #[error("{0}")]
    TotalEpoch(TotalEpochRefusal),
    /// Durable unlisted-recipient or native accounting refuses the
    /// authorization.
    #[error("{0}")]
    Accounting(AccountingRefusal),
    /// A contract transfer refuses with its closed reason and wire code.
    #[error("{0}")]
    ContractPayment(stellar_agent_core::sac_payment::SacPaymentError),
}

/// A refusal of durable unlisted-recipient or native accounting, kept apart from
/// the generic refusal because each names its own remedy.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum AccountingRefusal {
    /// The allowance is spent and the mint runs under policy authority.
    #[error("the unlisted-recipient allowance is spent; this payment needs a per-payment approval")]
    ApprovalRequired,
    /// An unlisted or native accounting sum exceeds its representation.
    #[error("the policy accounting sum overflows; nothing was recorded")]
    Overflow,
    /// An accounting contributor or native fee is negative.
    #[error("a policy accounting amount or fee is invalid")]
    Invalid,
}

impl AccountingRefusal {
    /// The refusal a window-store error names, when it is an accounting
    /// refusal.
    #[must_use]
    pub(crate) fn from_store(error: &crate::policy_state::WindowStoreError) -> Option<Self> {
        use crate::policy_state::WindowStoreError;
        match error {
            WindowStoreError::UnlistedApprovalRequired => Some(Self::ApprovalRequired),
            WindowStoreError::AccountingOverflow => Some(Self::Overflow),
            WindowStoreError::AccountingInvalid => Some(Self::Invalid),
            _ => None,
        }
    }

    /// The validation error the agent receives.
    #[must_use]
    pub fn validation_error(self) -> stellar_agent_core::error::ValidationError {
        use stellar_agent_core::error::ValidationError;
        match self {
            Self::ApprovalRequired => ValidationError::UnlistedApprovalRequired,
            Self::Overflow => ValidationError::AccountingOverflow,
            Self::Invalid => ValidationError::AccountingInvalid,
        }
    }
}

/// A refusal of the durable total-budget accounting, kept apart from the
/// generic refusal because each names its own remedy.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum TotalEpochRefusal {
    /// The policy pin cannot be read.
    #[error("total-budget accounting requires a readable policy pin ({detail})")]
    Unavailable {
        /// Why the pin cannot be read.
        detail: String,
    },
    /// A debit was sized under a policy other than the pinned one.
    #[error("the total-budget debit was sized under a policy other than the pinned one")]
    Stale,
    /// A debit names the digest that an earlier build's state retired.
    #[error("total-budget debits under this policy need a new signed policy")]
    Retired,
}

impl TotalEpochRefusal {
    /// The refusal a window-store error names, when it is an epoch refusal.
    #[must_use]
    pub(crate) fn from_store(error: &crate::policy_state::WindowStoreError) -> Option<Self> {
        use crate::policy_state::WindowStoreError;
        match error {
            WindowStoreError::TotalEpochUnavailable { detail } => Some(Self::Unavailable {
                detail: detail.clone(),
            }),
            WindowStoreError::TotalEpochStale => Some(Self::Stale),
            WindowStoreError::TotalEpochRetired => Some(Self::Retired),
            _ => None,
        }
    }

    /// The validation error the agent receives.
    #[must_use]
    pub(crate) fn validation_error(&self) -> stellar_agent_core::error::ValidationError {
        use stellar_agent_core::error::ValidationError;
        match self {
            Self::Unavailable { detail } => ValidationError::TotalEpochUnavailable {
                detail: detail.clone(),
            },
            Self::Stale => ValidationError::TotalEpochStale,
            Self::Retired => ValidationError::TotalEpochRetired,
        }
    }

    /// The stable wire code, one of `policy.total_epoch_*`.
    #[must_use]
    pub fn code(&self) -> &'static str {
        self.validation_error().code()
    }
}

/// Maps authorization store failures through the shared classifier, preserving policy
/// denial and refusing every remaining storage failure as unavailable.
pub(crate) fn store_error(
    error: crate::policy_state::WindowStoreError,
) -> CheckedAuthorizationError {
    if let Some(refusal) = CheckedAuthorizationError::from_store(&error) {
        return refusal;
    }
    match error {
        crate::policy_state::WindowStoreError::PolicyDenied { reason } => {
            CheckedAuthorizationError::PolicyDenied(reason)
        }
        _ => CheckedAuthorizationError::Refused(CheckedPrecondition::StoreUnavailable),
    }
}

impl CheckedAuthorizationError {
    /// The refusal a window-store error names on every path, when it names
    /// one: a total-budget epoch refusal, an accounting refusal, or a broken
    /// ledger precondition. Each caller maps every other store error in its
    /// own context. Authorization paths use [`store_error`] for the complete mapping.
    #[must_use]
    pub(crate) fn from_store(error: &crate::policy_state::WindowStoreError) -> Option<Self> {
        use crate::policy_state::WindowStoreError;
        if let Some(refusal) = TotalEpochRefusal::from_store(error) {
            return Some(Self::TotalEpoch(refusal));
        }
        if let Some(refusal) = AccountingRefusal::from_store(error) {
            return Some(Self::Accounting(refusal));
        }
        match error {
            WindowStoreError::DuplicateSequence { tx_hash } => {
                Some(Self::DuplicateSequence { tx_hash: *tx_hash })
            }
            WindowStoreError::AuthorizationRefused { precondition } => {
                Some(Self::Refused(*precondition))
            }
            _ => None,
        }
    }

    /// The agent-facing error, as the [`WalletError`] conversion gives it,
    /// after a refused precondition is logged under `path` with its label.
    ///
    /// For a signing point outside this crate: the precondition never
    /// crosses into the error, so the path that refuses logs it here.
    #[must_use]
    pub fn report(self, path: &'static str) -> WalletError {
        AuthorizedPathError::from(self).report(path)
    }
}

impl From<CheckedAuthorizationError> for WalletError {
    /// Converts checked authorization failures to public errors:
    ///
    /// - `DuplicateSequence` becomes
    ///   [`SubmissionError::TxAlreadySubmitted`](stellar_agent_core::error::SubmissionError::TxAlreadySubmitted),
    ///   with code `submission.tx_already_submitted`.
    /// - Policy denials retain the reason's wire code: `policy.deny.*`,
    ///   `account.floor_refused`, `account.unread`, or `account.stale`.
    /// - Disabled mainnet writes return `network.mainnet_write_forbidden`.
    /// - Total-budget epoch refusals retain `policy.total_epoch_*`.
    /// - Accounting refusals retain `policy.approval_required`,
    ///   `policy.accounting_overflow`, or `policy.accounting_invalid`.
    /// - Contract-payment refusals retain `validation.contract_*` or
    ///   `validation.asset_contract_not_deployed`.
    /// - [`CheckedPrecondition::IntentDivergence`] returns `simulation.divergence`.
    /// - Every other refused precondition returns `network.protected_authorization_refused`.
    ///
    /// Refused preconditions do not enter the public error; callers can log them separately.
    fn from(error: CheckedAuthorizationError) -> Self {
        match error {
            CheckedAuthorizationError::DuplicateSequence { tx_hash } => {
                stellar_agent_core::error::SubmissionError::TxAlreadySubmitted {
                    hash: stellar_agent_core::hex::encode(&tx_hash),
                }
                .into()
            }
            CheckedAuthorizationError::PolicyDenied(reason) => WalletError::PolicyDenied { reason },
            CheckedAuthorizationError::FeatureDisabled => {
                WalletError::Network(NetworkError::MainnetWriteForbidden)
            }
            CheckedAuthorizationError::Refused(CheckedPrecondition::IntentDivergence) => {
                WalletError::Network(NetworkError::IntentDivergence)
            }
            CheckedAuthorizationError::Refused(_) => {
                WalletError::Network(NetworkError::ProtectedAuthorizationRefused)
            }
            CheckedAuthorizationError::TotalEpoch(refusal) => refusal.validation_error().into(),
            CheckedAuthorizationError::Accounting(refusal) => refusal.validation_error().into(),
            CheckedAuthorizationError::ContractPayment(reason) => reason.into(),
        }
    }
}

/// The failure of an authorized signing or submit path: a broken
/// precondition, which the path logs before it reports its agent-facing
/// error, or an error of the path itself, which passes through unchanged.
#[derive(Debug)]
pub(crate) enum AuthorizedPathError {
    /// A precondition does not hold.
    Refused(CheckedPrecondition),
    /// The path failed for a reason of its own.
    Wallet(WalletError),
}

impl AuthorizedPathError {
    /// The agent-facing error. A refusal is logged under `path` with its
    /// precondition's label and converts as
    /// [`From<CheckedAuthorizationError>`] converts it.
    pub(crate) fn report(self, path: &'static str) -> WalletError {
        match self {
            Self::Refused(precondition) => {
                tracing::warn!(
                    path,
                    precondition = precondition.label(),
                    "protected authorization refused"
                );
                CheckedAuthorizationError::Refused(precondition).into()
            }
            Self::Wallet(error) => error,
        }
    }
}

impl From<CheckedAuthorizationError> for AuthorizedPathError {
    fn from(error: CheckedAuthorizationError) -> Self {
        match error {
            CheckedAuthorizationError::Refused(precondition) => Self::Refused(precondition),
            other => Self::Wallet(other.into()),
        }
    }
}

impl From<WalletError> for AuthorizedPathError {
    fn from(error: WalletError) -> Self {
        Self::Wallet(error)
    }
}

/// Returns `Ok(())` when `holds`, else the refusal of `precondition`.
pub(crate) fn require(
    holds: bool,
    precondition: CheckedPrecondition,
) -> Result<(), CheckedAuthorizationError> {
    if holds {
        Ok(())
    } else {
        Err(CheckedAuthorizationError::Refused(precondition))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `WindowStoreError::DuplicateSequence` preserves the blocking transaction hash
    /// across `from_store`, `store_error`, and `operation_refusal`, and suppresses
    /// refused-envelope metadata in `submission_details`. Genuine store errors remain distinct.
    #[test]
    fn duplicate_sequence_preserves_only_the_blocking_identity() {
        use crate::policy_state::WindowStoreError;
        let blocking = [0xa1; 32];
        let blocking_hex = stellar_agent_core::hex::encode(&blocking);
        let store_err = WindowStoreError::DuplicateSequence { tx_hash: blocking };

        let expected_from_store =
            CheckedAuthorizationError::DuplicateSequence { tx_hash: blocking };
        assert_eq!(
            CheckedAuthorizationError::from_store(&store_err),
            Some(expected_from_store.clone())
        );
        let from_store_error =
            store_error(WindowStoreError::DuplicateSequence { tx_hash: blocking });
        assert_eq!(from_store_error, expected_from_store);

        let b_signed =
            stellar_agent_test_support::signed_envelope::SignedTestEnvelope::builder([7; 32])
                .network_passphrase(stellar_agent_core::profile::caip2::MAINNET_PASSPHRASE)
                .time_bounds(0, 1_900_000_000)
                .build();
        for error in [
            WalletError::from(expected_from_store),
            WalletError::from(from_store_error),
            crate::operation_entry::operation_refusal(WindowStoreError::DuplicateSequence {
                tx_hash: blocking,
            }),
        ] {
            assert_eq!(error.code(), "submission.tx_already_submitted");
            let maybe_details = crate::submission_flow::submission_details(
                &error,
                b_signed.envelope_xdr(),
                "stellar_transaction_status",
            );
            assert!(maybe_details.is_some(), "recovery details");
            if let Some(details) = maybe_details {
                assert_eq!(details["tx_hash"], blocking_hex);
                assert!(
                    details.get("envelope_hash").is_none(),
                    "must not derive envelope_hash from B: {details}"
                );
                assert!(
                    details["recovery"].get("earliest_retry_ms").is_none(),
                    "must not derive retry bound from B: {details}"
                );
                assert_eq!(
                    details["recovery"]["retry_time_unavailable"], "MissingBound",
                    "{details}"
                );
                assert_eq!(details["reconcile_with"], "stellar_transaction_status");
                let rendered = details.to_string();
                assert!(!rendered.contains(b_signed.tx_hash_hex()));
                assert!(!rendered.contains(&crate::envelope_hash_hex(b_signed.envelope_xdr())));
            }
        }

        // Exact signed resend preserves the original envelope hash and retry bound,
        // while an unsigned envelope of the same transaction still suppresses both.
        let resend_err = WalletError::Submission(
            stellar_agent_core::error::SubmissionError::TxAlreadySubmitted {
                hash: b_signed.tx_hash_hex().to_owned(),
            },
        );
        let maybe_resend = crate::submission_flow::submission_details(
            &resend_err,
            b_signed.envelope_xdr(),
            "stellar_transaction_status",
        );
        assert!(maybe_resend.is_some(), "resend recovery details");
        if let Some(resend_details) = maybe_resend {
            assert_eq!(resend_details["tx_hash"], b_signed.tx_hash_hex());
            assert_eq!(
                resend_details["envelope_hash"],
                crate::envelope_hash_hex(b_signed.envelope_xdr())
            );
            assert!(resend_details["recovery"]["earliest_retry_ms"].is_u64());
        }

        let decoded = <stellar_xdr::TransactionEnvelope as stellar_xdr::ReadXdr>::from_xdr_base64(
            b_signed.envelope_xdr(),
            stellar_xdr::Limits::none(),
        );
        assert!(decoded.is_ok(), "decode signed envelope");
        if let Ok(mut unsigned_env) = decoded {
            if let stellar_xdr::TransactionEnvelope::Tx(env) = &mut unsigned_env {
                env.signatures = stellar_xdr::VecM::default();
            }
            let encoded =
                <stellar_xdr::TransactionEnvelope as stellar_xdr::WriteXdr>::to_xdr_base64(
                    &unsigned_env,
                    stellar_xdr::Limits::none(),
                );
            assert!(encoded.is_ok(), "encode unsigned envelope");
            if let Ok(unsigned_xdr) = encoded {
                let maybe_unsigned = crate::submission_flow::submission_details(
                    &resend_err,
                    &unsigned_xdr,
                    "stellar_transaction_status",
                );
                assert!(maybe_unsigned.is_some(), "unsigned recovery details");
                if let Some(unsigned_details) = maybe_unsigned {
                    assert_eq!(unsigned_details["tx_hash"], b_signed.tx_hash_hex());
                    assert!(unsigned_details.get("envelope_hash").is_none());
                    assert!(
                        unsigned_details["recovery"]
                            .get("earliest_retry_ms")
                            .is_none()
                    );
                }
            }
        }

        let invalid = WindowStoreError::Invalid {
            detail: "corrupt receipt file".to_owned(),
        };
        assert!(CheckedAuthorizationError::from_store(&invalid).is_none());
        assert_eq!(
            WalletError::from(store_error(WindowStoreError::Invalid {
                detail: "corrupt receipt file".to_owned(),
            }))
            .code(),
            "network.protected_authorization_refused"
        );
        assert_eq!(
            crate::operation_entry::operation_refusal(invalid).code(),
            "submission.record_unavailable"
        );
    }

    #[test]
    fn authorization_store_error_preserves_each_mapping_arm() {
        use crate::policy_state::WindowStoreError as E;
        use CheckedAuthorizationError as A;
        let reason = Box::new(stellar_agent_core::policy::DenyReason::AssetNotAllowlisted);
        for (error, expected) in [
            (E::TotalEpochStale, A::TotalEpoch(TotalEpochRefusal::Stale)),
            (
                E::AccountingOverflow,
                A::Accounting(AccountingRefusal::Overflow),
            ),
            (
                E::AuthorizationRefused {
                    precondition: CheckedPrecondition::NotOpen,
                },
                A::Refused(CheckedPrecondition::NotOpen),
            ),
            (
                E::PolicyDenied {
                    reason: reason.clone(),
                },
                A::PolicyDenied(reason),
            ),
            (
                E::Keyring {
                    detail: "private evidence failure".into(),
                },
                A::Refused(CheckedPrecondition::StoreUnavailable),
            ),
        ] {
            assert_eq!(store_error(error), expected);
        }
    }

    fn shared_store_refusals() -> [(
        crate::policy_state::WindowStoreError,
        CheckedAuthorizationError,
        &'static str,
    ); 6] {
        use crate::policy_state::WindowStoreError as E;
        use CheckedAuthorizationError as A;
        [
            (
                E::TotalEpochUnavailable {
                    detail: "pin unreadable".to_owned(),
                },
                A::TotalEpoch(TotalEpochRefusal::Unavailable {
                    detail: "pin unreadable".to_owned(),
                }),
                "policy.total_epoch_unavailable",
            ),
            (
                E::TotalEpochStale,
                A::TotalEpoch(TotalEpochRefusal::Stale),
                "policy.total_epoch_stale",
            ),
            (
                E::TotalEpochRetired,
                A::TotalEpoch(TotalEpochRefusal::Retired),
                "policy.total_epoch_retired",
            ),
            (
                E::UnlistedApprovalRequired,
                A::Accounting(AccountingRefusal::ApprovalRequired),
                "policy.approval_required",
            ),
            (
                E::AccountingOverflow,
                A::Accounting(AccountingRefusal::Overflow),
                "policy.accounting_overflow",
            ),
            (
                E::AccountingInvalid,
                A::Accounting(AccountingRefusal::Invalid),
                "policy.accounting_invalid",
            ),
        ]
    }

    #[test]
    fn the_store_classification_names_each_shared_refusal() {
        use crate::policy_state::WindowStoreError;
        for (error, expected) in shared_store_refusals()
            .map(|(error, expected, _)| (error, expected))
            .into_iter()
            .chain([(
                WindowStoreError::AuthorizationRefused {
                    precondition: CheckedPrecondition::TxHash,
                },
                CheckedAuthorizationError::Refused(CheckedPrecondition::TxHash),
            )])
        {
            assert_eq!(
                CheckedAuthorizationError::from_store(&error),
                Some(expected.clone())
            );
            let epoch = match &expected {
                CheckedAuthorizationError::TotalEpoch(refusal) => Some(refusal.clone()),
                _ => None,
            };
            let accounting = match expected {
                CheckedAuthorizationError::Accounting(refusal) => Some(refusal),
                _ => None,
            };
            assert_eq!(TotalEpochRefusal::from_store(&error), epoch);
            assert_eq!(AccountingRefusal::from_store(&error), accounting);
        }
    }

    #[test]
    fn the_store_classification_leaves_contextual_errors_to_the_caller() {
        use crate::policy_state::WindowStoreError as E;
        for error in [
            E::PolicyDenied {
                reason: Box::new(stellar_agent_core::policy::DenyReason::AssetNotAllowlisted),
            },
            E::DuplicateReservation,
            E::DuplicateConsumption,
            E::BusinessIdConflict,
            E::ChainMismatch,
            E::WriterLocked,
        ] {
            assert_eq!(CheckedAuthorizationError::from_store(&error), None);
            assert_eq!(TotalEpochRefusal::from_store(&error), None);
            assert_eq!(AccountingRefusal::from_store(&error), None);
        }
    }

    #[test]
    fn every_store_method_reports_the_shared_refusals_alike() {
        for (error, expected, code) in shared_store_refusals() {
            let wallet = WalletError::from(expected);
            assert_eq!(error.operation_error().map(|e| e.code()), Some(code));
            assert_eq!(error.submission_code(), code);
            assert_eq!(
                error.operation_error().map(|e| e.to_string()),
                Some(wallet.to_string())
            );
            let carrier = CheckedAuthorizationError::from_store(&error);
            assert_eq!(
                carrier.clone().map(|e| WalletError::from(e).code()),
                Some(code)
            );
            assert_eq!(carrier.clone().map(|e| e.report("test").code()), Some(code));
            assert_eq!(
                carrier.map(|e| e.report("test").to_string()),
                Some(wallet.to_string())
            );
            let epoch = TotalEpochRefusal::from_store(&error);
            assert_eq!(
                error.total_epoch_error().map(|e| e.code()),
                epoch.as_ref().map(|e| e.code())
            );
            assert_eq!(
                error.total_epoch_error().map(|e| e.to_string()),
                epoch.as_ref().map(|e| e.validation_error().to_string())
            );
            if let Some(epoch) = epoch {
                assert_eq!(epoch.code(), code);
            } else {
                assert!(error.total_epoch_error().is_none());
            }
            if code == "policy.total_epoch_unavailable" {
                assert!(wallet.to_string().contains("pin unreadable"));
                assert!(
                    error
                        .total_epoch_error()
                        .is_some_and(|e| e.to_string().contains("pin unreadable"))
                );
            }
        }
    }

    #[test]
    fn a_ledger_precondition_is_no_operation_error() {
        let error = crate::policy_state::WindowStoreError::AuthorizationRefused {
            precondition: CheckedPrecondition::NotOpen,
        };
        assert!(error.operation_error().is_none());
        assert!(error.total_epoch_error().is_none());
        assert_eq!(error.submission_code(), "submission.record_unavailable");
    }

    #[test]
    fn the_authorized_path_keeps_the_wallet_conversion_of_every_carrier() {
        use CheckedAuthorizationError as A;
        for error in [
            A::PolicyDenied(Box::new(
                stellar_agent_core::policy::DenyReason::AssetNotAllowlisted,
            )),
            A::FeatureDisabled,
            A::TotalEpoch(TotalEpochRefusal::Stale),
            A::TotalEpoch(TotalEpochRefusal::Retired),
            A::TotalEpoch(TotalEpochRefusal::Unavailable {
                detail: "pin unreadable".to_owned(),
            }),
            A::Accounting(AccountingRefusal::ApprovalRequired),
            A::Accounting(AccountingRefusal::Overflow),
            A::Accounting(AccountingRefusal::Invalid),
            A::ContractPayment(stellar_agent_core::sac_payment::SacPaymentError::Unavailable),
        ] {
            assert!(matches!(
                AuthorizedPathError::from(error.clone()),
                AuthorizedPathError::Wallet(_)
            ));
            let reported = error.clone().report("test");
            let wallet = WalletError::from(error);
            assert_eq!(reported.code(), wallet.code());
            assert_eq!(reported.to_string(), wallet.to_string());
        }
        assert!(matches!(
            AuthorizedPathError::from(A::Refused(CheckedPrecondition::TxHash)),
            AuthorizedPathError::Refused(CheckedPrecondition::TxHash)
        ));
    }

    /// The three epoch refusals of a mint keep their own codes through the
    /// authorization store-error mapper, the wallet conversion, and the authorized path.
    #[cfg(feature = "mainnet-write")]
    #[test]
    fn a_mint_epoch_refusal_keeps_its_code() {
        use crate::policy_state::WindowStoreError;
        let reason = Box::new(stellar_agent_core::policy::DenyReason::AssetNotAllowlisted);
        let denied = store_error(WindowStoreError::PolicyDenied {
            reason: reason.clone(),
        });
        assert_eq!(
            denied,
            CheckedAuthorizationError::PolicyDenied(reason.clone())
        );
        assert_eq!(WalletError::from(denied).code(), reason.wire_code());
        for (error, expected) in [
            (
                WindowStoreError::DuplicateReservation,
                CheckedAuthorizationError::Refused(CheckedPrecondition::StoreUnavailable),
            ),
            (
                WindowStoreError::AuthorizationRefused {
                    precondition: CheckedPrecondition::NotOpen,
                },
                CheckedAuthorizationError::Refused(CheckedPrecondition::NotOpen),
            ),
            (
                WindowStoreError::TotalEpochStale,
                CheckedAuthorizationError::TotalEpoch(TotalEpochRefusal::Stale),
            ),
        ] {
            assert_eq!(store_error(error), expected);
        }
        for (error, code) in [
            (
                WindowStoreError::TotalEpochUnavailable {
                    detail: "pin unreadable".to_owned(),
                },
                "policy.total_epoch_unavailable",
            ),
            (
                WindowStoreError::TotalEpochStale,
                "policy.total_epoch_stale",
            ),
            (
                WindowStoreError::TotalEpochRetired,
                "policy.total_epoch_retired",
            ),
        ] {
            let refused = store_error(error);
            assert_eq!(WalletError::from(refused.clone()).code(), code);
            assert_eq!(refused.report("mint").code(), code);
        }
    }

    /// The unlisted-recipient accounting refusals keep their codes from the
    /// store through the operation and submission adapters and authorization mapper, the
    /// wallet conversion, and the authorized path.
    #[cfg(feature = "mainnet-write")]
    #[test]
    fn accounting_carriers_keep_their_codes() {
        use crate::policy_state::WindowStoreError;
        for (error, refusal, code) in [
            (
                WindowStoreError::UnlistedApprovalRequired,
                AccountingRefusal::ApprovalRequired,
                "policy.approval_required",
            ),
            (
                WindowStoreError::AccountingOverflow,
                AccountingRefusal::Overflow,
                "policy.accounting_overflow",
            ),
            (
                WindowStoreError::AccountingInvalid,
                AccountingRefusal::Invalid,
                "policy.accounting_invalid",
            ),
        ] {
            assert_eq!(error.operation_error().map(|e| e.code()), Some(code));
            assert_eq!(error.submission_code(), code);
            let refused = store_error(error);
            assert_eq!(refused, CheckedAuthorizationError::Accounting(refusal));
            assert_eq!(WalletError::from(refused.clone()).code(), code);
            assert_eq!(refused.report("mint").code(), code);
        }
    }

    /// Every precondition, through an exhaustive match so a new variant fails
    /// to compile here until it is listed.
    fn every_precondition() -> Vec<CheckedPrecondition> {
        use CheckedPrecondition as P;
        let all = [
            P::NameSourceNotFlag,
            P::DefaultProfile,
            P::EndpointFlagRefused,
            P::DerivedNameMismatch,
            P::DiskViewMismatch,
            P::ClockUnavailable,
            P::ProtectedPolicyMismatch,
            P::EnablementSequenceMismatch,
            P::EndpointUnavailable,
            P::EndpointProtocolUnsupported,
            P::EndpointNetworkMismatch,
            P::EnablementHostMismatch,
            P::FeeBumpRefused,
            P::EnvelopeShape,
            P::EnvelopePreSigned,
            P::DeadlineMissing,
            P::DeadlineElapsed,
            P::DeadlineTooFar,
            P::DeadlineWithinMargin,
            P::FeeAboveCap,
            P::AccountUnavailable,
            P::PolicyEvaluationFailed,
            P::WitnessThresholdMissing,
            P::WitnessOracleMissing,
            P::WitnessRequired,
            P::WitnessSameHost,
            P::WitnessOracleUnbound,
            P::ApprovalProfileMismatch,
            P::ApprovalChainMismatch,
            P::ApprovalSubjectMismatch,
            P::ApprovalKindMismatch,
            P::ApprovalExpired,
            P::ApprovalRevoked,
            P::ApprovalNotFound,
            P::ApprovalReceiptMismatch,
            P::ApprovalConsentMissing,
            P::ApprovalTtlExceedsRule,
            P::ApprovalPolicyMismatch,
            P::AuditProfileMismatch,
            P::AuditStale,
            P::SignerCoordinateMismatch,
            P::StoreUnavailable,
            P::IntentShape,
            P::IntentPayeeProtocolUnsupported,
            P::IntentNetworkMismatch,
            P::IntentPayerMismatch,
            P::DerivationMismatch,
            P::AuthEntriesMismatch,
            P::ProfileMismatch,
            P::ChainNotMainnet,
            P::ChainMismatch,
            P::ConsumerMismatch,
            P::SignerKeyMismatch,
            P::SignerRoleMismatch,
            P::EndpointPresence,
            P::EndpointAuthority,
            P::EndpointClient,
            P::PolicySequence,
            P::PolicyDigest,
            P::EnablementMismatch,
            P::ApprovalNonce,
            P::ApprovalExpiry,
            P::ReservationMismatch,
            P::WitnessSubject,
            P::AuditLogPath,
            P::AuditProvenance,
            P::AuditSegment,
            P::AuditCount,
            P::NotYetValid,
            P::Expired,
            P::LifetimeInvalid,
            P::UnsignedEnvelope,
            P::TxHash,
            P::SourceAccount,
            P::Sequence,
            P::IntentDigest,
            P::EntryNonce,
            P::EntryExpiration,
            P::PreimageAddress,
            P::IntentRecordMismatch,
            P::IntentMismatch,
            P::IntentDivergence,
            P::PredecessorMismatch,
            P::FinalEnvelope,
            P::RootInvocation,
            P::InnerTxHash,
            P::OuterTxHashAbsent,
            P::OuterTxHash,
            P::FeeSource,
            P::MaxFee,
            P::MessageHomeDomain,
            P::MessageWebAuthDomain,
            P::MessageServerKey,
            P::MessageContent,
            P::DomainMismatch,
            P::BindingMismatch,
            P::ContentDigest,
            P::EntriesDigest,
            P::BindingsDigest,
            P::HoldsMismatch,
            P::DuplicateOpen,
            P::TooManyOpen,
            P::ApprovalNonceReused,
            P::PolicyPinAbsent,
            P::PolicyPinMalformed,
            P::PolicyPinMismatch,
            P::UnknownAuthorization,
            P::NotOpen,
            P::AuditNotAnchored,
            P::SignatureInvalid,
            P::MessageUseMismatch,
            P::MessageClientAccount,
            P::FreshDecisionRequiresApproval,
            P::AuthorityScopeMismatch,
            P::AuthorityMismatch,
            P::ToolsetRestrictionConsumer,
            P::ToolsetRestrictionMismatch,
            P::ToolsetGrantExpired,
            P::StoreMismatch,
        ];
        for precondition in all {
            match precondition {
                P::NameSourceNotFlag
                | P::DefaultProfile
                | P::EndpointFlagRefused
                | P::DerivedNameMismatch
                | P::DiskViewMismatch
                | P::ClockUnavailable
                | P::ProtectedPolicyMismatch
                | P::EnablementSequenceMismatch
                | P::EndpointUnavailable
                | P::EndpointProtocolUnsupported
                | P::EndpointNetworkMismatch
                | P::EnablementHostMismatch
                | P::FeeBumpRefused
                | P::EnvelopeShape
                | P::DeadlineMissing
                | P::DeadlineElapsed
                | P::DeadlineTooFar
                | P::DeadlineWithinMargin
                | P::EnvelopePreSigned
                | P::FeeAboveCap
                | P::AccountUnavailable
                | P::PolicyEvaluationFailed
                | P::WitnessThresholdMissing
                | P::WitnessOracleMissing
                | P::WitnessRequired
                | P::WitnessSameHost
                | P::WitnessOracleUnbound
                | P::ApprovalProfileMismatch
                | P::ApprovalChainMismatch
                | P::ApprovalSubjectMismatch
                | P::ApprovalKindMismatch
                | P::ApprovalExpired
                | P::ApprovalRevoked
                | P::ApprovalNotFound
                | P::ApprovalReceiptMismatch
                | P::ApprovalConsentMissing
                | P::ApprovalTtlExceedsRule
                | P::ApprovalPolicyMismatch
                | P::AuditProfileMismatch
                | P::AuditStale
                | P::SignerCoordinateMismatch
                | P::StoreUnavailable
                | P::IntentShape
                | P::IntentPayeeProtocolUnsupported
                | P::IntentNetworkMismatch
                | P::IntentPayerMismatch
                | P::DerivationMismatch
                | P::AuthEntriesMismatch
                | P::ProfileMismatch
                | P::ChainNotMainnet
                | P::ChainMismatch
                | P::ConsumerMismatch
                | P::SignerKeyMismatch
                | P::SignerRoleMismatch
                | P::EndpointPresence
                | P::EndpointAuthority
                | P::EndpointClient
                | P::PolicySequence
                | P::PolicyDigest
                | P::EnablementMismatch
                | P::ApprovalNonce
                | P::ApprovalExpiry
                | P::ReservationMismatch
                | P::WitnessSubject
                | P::AuditProvenance
                | P::AuditSegment
                | P::AuditLogPath
                | P::AuditCount
                | P::NotYetValid
                | P::Expired
                | P::LifetimeInvalid
                | P::UnsignedEnvelope
                | P::TxHash
                | P::SourceAccount
                | P::Sequence
                | P::IntentDigest
                | P::EntryNonce
                | P::EntryExpiration
                | P::PreimageAddress
                | P::IntentRecordMismatch
                | P::IntentMismatch
                | P::IntentDivergence
                | P::PredecessorMismatch
                | P::FinalEnvelope
                | P::RootInvocation
                | P::InnerTxHash
                | P::OuterTxHashAbsent
                | P::OuterTxHash
                | P::FeeSource
                | P::MaxFee
                | P::MessageHomeDomain
                | P::MessageWebAuthDomain
                | P::MessageServerKey
                | P::MessageContent
                | P::DomainMismatch
                | P::BindingMismatch
                | P::ContentDigest
                | P::EntriesDigest
                | P::BindingsDigest
                | P::HoldsMismatch
                | P::DuplicateOpen
                | P::TooManyOpen
                | P::ApprovalNonceReused
                | P::PolicyPinAbsent
                | P::PolicyPinMalformed
                | P::PolicyPinMismatch
                | P::UnknownAuthorization
                | P::NotOpen
                | P::AuditNotAnchored
                | P::SignatureInvalid
                | P::MessageUseMismatch
                | P::MessageClientAccount
                | P::FreshDecisionRequiresApproval
                | P::AuthorityScopeMismatch
                | P::AuthorityMismatch
                | P::ToolsetRestrictionConsumer
                | P::ToolsetRestrictionMismatch
                | P::ToolsetGrantExpired
                | P::StoreMismatch => {}
            }
        }
        all.to_vec()
    }

    /// Every refused precondition but a canonical intent divergence maps to
    /// the one agent-facing code; the divergence maps to
    /// `simulation.divergence`. No text names its precondition; a disabled
    /// build maps to the write refusal.
    #[test]
    fn every_refusal_but_the_divergence_maps_to_the_one_generic_code() {
        let all = every_precondition();
        let expected = [
            "name_source_not_flag",
            "default_profile",
            "endpoint_flag_refused",
            "derived_name_mismatch",
            "disk_view_mismatch",
            "clock_unavailable",
            "protected_policy_mismatch",
            "enablement_sequence_mismatch",
            "endpoint_unavailable",
            "endpoint_protocol_unsupported",
            "endpoint_network_mismatch",
            "enablement_host_mismatch",
            "fee_bump_refused",
            "envelope_shape",
            "envelope_pre_signed",
            "deadline_missing",
            "deadline_elapsed",
            "deadline_too_far",
            "deadline_within_margin",
            "fee_above_cap",
            "account_unavailable",
            "policy_evaluation_failed",
            "witness_threshold_missing",
            "witness_oracle_missing",
            "witness_required",
            "witness_same_host",
            "witness_oracle_unbound",
            "approval_profile_mismatch",
            "approval_chain_mismatch",
            "approval_subject_mismatch",
            "approval_kind_mismatch",
            "approval_expired",
            "approval_revoked",
            "approval_not_found",
            "approval_receipt_mismatch",
            "approval_consent_missing",
            "approval_ttl_exceeds_rule",
            "approval_policy_mismatch",
            "audit_profile_mismatch",
            "audit_stale",
            "signer_coordinate_mismatch",
            "store_unavailable",
            "intent_shape",
            "intent_payee_protocol_unsupported",
            "intent_network_mismatch",
            "intent_payer_mismatch",
            "derivation_mismatch",
            "auth_entries_mismatch",
            "profile_mismatch",
            "chain_not_mainnet",
            "chain_mismatch",
            "consumer_mismatch",
            "signer_key_mismatch",
            "signer_role_mismatch",
            "endpoint_presence",
            "endpoint_authority",
            "endpoint_client",
            "policy_sequence",
            "policy_digest",
            "enablement_mismatch",
            "approval_nonce",
            "approval_expiry",
            "reservation_mismatch",
            "witness_subject",
            "audit_log_path",
            "audit_provenance",
            "audit_segment",
            "audit_count",
            "not_yet_valid",
            "expired",
            "lifetime_invalid",
            "unsigned_envelope",
            "tx_hash",
            "source_account",
            "sequence",
            "intent_digest",
            "entry_nonce",
            "entry_expiration",
            "preimage_address",
            "intent_record_mismatch",
            "intent_mismatch",
            "intent_divergence",
            "predecessor_mismatch",
            "final_envelope",
            "root_invocation",
            "inner_tx_hash",
            "outer_tx_hash_absent",
            "outer_tx_hash",
            "fee_source",
            "max_fee",
            "message_home_domain",
            "message_web_auth_domain",
            "message_server_key",
            "message_content",
            "domain_mismatch",
            "binding_mismatch",
            "content_digest",
            "entries_digest",
            "bindings_digest",
            "holds_mismatch",
            "duplicate_open",
            "too_many_open",
            "approval_nonce_reused",
            "policy_pin_absent",
            "policy_pin_malformed",
            "policy_pin_mismatch",
            "unknown_authorization",
            "not_open",
            "audit_not_anchored",
            "signature_invalid",
            "message_use_mismatch",
            "message_client_account",
            "fresh_decision_requires_approval",
            "authority_scope_mismatch",
            "authority_mismatch",
            "toolset_restriction_consumer",
            "toolset_restriction_mismatch",
            "toolset_grant_expired",
            "store_mismatch",
        ];
        assert_eq!(all.iter().map(|p| p.label()).collect::<Vec<_>>(), expected);
        let mut labels: Vec<_> = all.iter().map(|p| p.label()).collect();
        labels.sort_unstable();
        labels.dedup();
        assert_eq!(labels.len(), all.len(), "labels are distinct");
        for precondition in all {
            let error = WalletError::from(CheckedAuthorizationError::Refused(precondition));
            let expected = if precondition == CheckedPrecondition::IntentDivergence {
                "simulation.divergence"
            } else {
                "network.protected_authorization_refused"
            };
            assert_eq!(error.code(), expected, "{precondition}");
            let text = error.to_string();
            assert!(!text.contains(precondition.label()), "{text}");
            assert!(
                CheckedAuthorizationError::Refused(precondition)
                    .to_string()
                    .contains(precondition.label())
            );
        }
        assert_eq!(
            WalletError::from(CheckedAuthorizationError::FeatureDisabled).code(),
            "network.mainnet_write_forbidden"
        );
    }

    /// The logging report gives the agent-facing error of the conversion.
    #[test]
    fn report_gives_the_converted_error() {
        for precondition in every_precondition() {
            let error = CheckedAuthorizationError::Refused(precondition);
            assert_eq!(
                error.clone().report("test").code(),
                WalletError::from(error).code(),
                "{precondition}"
            );
        }
        assert_eq!(
            CheckedAuthorizationError::FeatureDisabled
                .report("test")
                .code(),
            "network.mainnet_write_forbidden"
        );
    }

    #[test]
    fn require_refuses_with_its_precondition() {
        assert_eq!(require(true, CheckedPrecondition::TxHash), Ok(()));
        assert_eq!(
            require(false, CheckedPrecondition::TxHash),
            Err(CheckedAuthorizationError::Refused(
                CheckedPrecondition::TxHash
            ))
        );
    }
    #[test]
    fn policy_denied_maps_to_policy_code() {
        let reason = stellar_agent_core::policy::DenyReason::AssetNotAllowlisted;
        let expected = reason.wire_code();
        let error: WalletError = CheckedAuthorizationError::PolicyDenied(Box::new(reason)).into();
        assert!(matches!(error, WalletError::PolicyDenied { .. }));
        assert_eq!(error.code(), expected);
    }
}
