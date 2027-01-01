//! Decides whether a tool call may proceed: the engine trait, its decision
//! types, and the tool registration record a decision reads.
//!
//! The process chooses one [`PolicyEngine`] at start. A successful evaluation
//! yields a [`Decision`], and a caller refuses the call when the evaluation
//! fails.
//! [`NoopPolicyEngine`] refuses destructive tools on a protected profile.
//! [`PolicyEngineV1`](v1::PolicyEngineV1) evaluates an owner-signed policy.
//!
//! [`ToolDescriptor`] holds the tool annotations a policy reads. It comes from
//! [`McpToolRegistration`], not from the protocol-level tool type of the MCP
//! library.

use crate::{
    approval::ApprovalError,
    profile::{name::ENROLL_OWNER_KEY_HELP_COMMAND, schema::Profile},
};

/// Startup advisories for verified policy tool coverage.
pub mod advisory;

/// The typed-criteria engine over an owner-signed policy, selected by
/// `PolicyEngineKind::V1`.
pub mod v1;

/// The policy pin: the sequence, digest, and owner of the signed policy an
/// installation last verified, read and written under the window-state
/// store's lock.
pub mod pin;

/// Shared and exclusive advisory locks over one window-state keyring entry's
/// lock file, shared by the store, its authorization ledger, and the policy pin.
pub mod state_lock;

/// Value effects of caller-supplied transaction envelopes.
pub mod transaction_effects;

pub use v1::criteria::state_store::policy_now_ms;
mod explanation;
mod snapshot;
pub use snapshot::{PolicyEvaluationInputs, PolicyEvaluationSnapshot};

/// Refuses the server start when the tool registry or the policy engine
/// cannot be built.
///
/// No failure here falls back to a weaker setup. A duplicate tool name could
/// put `destructive_hint = false` over a tool that declares `true` and pass
/// the protected write gate; the link order that decides which registration
/// wins differs between builds. An unknown engine kind could drop the
/// restrictions the operator selected.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum BuildRegistryError {
    /// Two [`McpToolRegistration`] values carry the same `name`.
    #[error(
        "duplicate McpToolRegistration for tool name `{name}`: \
         each tool must be registered exactly once; a duplicate name is a \
         compile-time authoring error"
    )]
    DuplicateRegistration {
        /// The duplicated tool name.
        name: &'static str,
    },

    /// The nonce mint could not be constructed from the profile.
    #[error("nonce mint construction failed at startup: {detail}")]
    NonceMintInit {
        /// Non-secret diagnostic detail.
        detail: String,
    },

    /// The keyring entry of the owner key could not be opened, for example
    /// because no keyring store is registered.
    #[error("cannot open owner-key keyring entry for profile '{profile}': {detail}")]
    OwnerKeyringEntryUnreadable {
        /// Profile name whose owner-key entry could not be opened.
        profile: String,
        /// Classified keyring message without key material.
        detail: String,
    },

    /// The keyring holds no owner key for the profile.
    #[error("owner key not found in keyring for profile '{profile}': {detail}")]
    OwnerKeyAbsent {
        /// Profile name whose owner key is absent.
        profile: String,
        /// Fixed diagnostic text.
        detail: String,
    },

    /// The owner key could not be read for a reason other than its absence,
    /// such as a non-interactive Windows session or a platform-store failure.
    ///
    /// Separate from [`Self::OwnerKeyAbsent`] so that the operator fixes the
    /// session or the store instead of enrolling the key again.
    #[error("cannot read owner key for profile '{profile}' from the keyring: {detail} ({code})")]
    OwnerKeyringReadFailed {
        /// Profile name whose owner-key read failed.
        profile: String,
        /// Classified wire code (e.g. `auth.keyring_interactive_session_required`).
        code: &'static str,
        /// Classified message without key material.
        detail: String,
    },

    /// The owner entry is in the ambiguous older base64 form.
    #[error(
        "owner key for profile '{profile}' is in the older base64 form; enroll the owner public key again"
    )]
    OwnerKeyOlderForm {
        /// Profile whose owner entry needs enrollment.
        profile: String,
    },

    /// The owner entry is neither a G-strkey nor the older form.
    #[error("owner key for profile '{profile}' cannot be decoded: {detail}")]
    OwnerKeyDecodeFailed {
        /// Profile whose owner entry cannot be decoded.
        profile: String,
        /// Fixed diagnostic with no stored value.
        detail: String,
    },

    /// The policy directory could not be resolved, because
    /// [`crate::profile::schema::canonical_data_root`] finds no data directory.
    #[error(
        "cannot determine OS-conventional data directory for policy files; \
         ensure HOME is set in the process environment"
    )]
    PolicyDirResolutionFailed,

    /// The profile directory could not be resolved, for the cause that
    /// [`Self::PolicyDirResolutionFailed`] names.
    #[error(
        "cannot determine OS-conventional data directory for profile files; \
         ensure HOME is set in the process environment"
    )]
    ProfileDirResolutionFailed,

    /// The signed policy did not load: file access, parsing, the owner
    /// signature, the protected minimum, or the pin comparison refused it.
    #[error("policy file load or verification failed for profile '{profile}': {source}")]
    PolicyFileLoadFailed {
        /// Profile name for which the policy load failed.
        profile: String,
        /// The refusal of the load.
        source: crate::policy::PolicyError,
    },

    /// The profile names a `PolicyEngineKind` this build does not support.
    #[error(
        "unsupported PolicyEngineKind variant '{kind}': \
         upgrade stellar-agent-mcp to a version that supports this engine kind, \
         or reset the profile engine to 'noop'"
    )]
    UnsupportedEngineKind {
        /// `Debug` text of the engine kind the profile names.
        kind: String,
    },

    /// The policy engine could not be constructed for a reason without a
    /// variant of its own. Use a typed variant when one applies.
    #[error("policy engine construction failed at startup: {detail}")]
    PolicyEngineError {
        /// Diagnostic without key material.
        detail: String,
    },
}

/// The value shape a tool declares at registration.
///
/// An annotation without `value_kind` declares [`Self::ReadOnly`]. Annotate
/// every tool that moves value: the value criteria deny such a tool when its
/// effects are missing. A read-only call skips the value checks of
/// `asset_allowlist`, `memo_binding`, `per_tx_cap`, `per_period_cap`,
/// `total_budget`, and `approval_above`.
///
/// The effects of one call are its [`crate::policy::v1::ValueClass`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ToolValueKind {
    /// The tool moves no on-chain value.
    #[default]
    ReadOnly,
    /// The tool moves value; each call resolves its concrete effects.
    MovesValue,
    /// The tool signs caller-supplied material whose value effect cannot always
    /// be resolved, such as the SEP-43 transaction and authorization-entry
    /// signing tools.
    OpaqueSign,
}

/// The tool facts a [`PolicyEngine`] decides on.
///
/// Build it with [`ToolDescriptor::from_registration`] and set `chain_id`
/// before the evaluation.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct ToolDescriptor {
    /// The registered MCP tool name (e.g. `"stellar_pay"`).
    pub name: String,
    /// Whether the tool carries `destructiveHint: true` per MCP annotations.
    pub destructive_hint: bool,
    /// Whether the tool carries `readOnlyHint: true` per MCP annotations.
    pub read_only_hint: bool,
    /// Whether the call must name a CAIP-2 `chain_id`.
    ///
    /// Engines do not read this field. When it is `true`, the MCP dispatch gate
    /// compares the `chain_id` of the call with the profile's chain before the
    /// policy evaluation, and refuses a mismatch.
    pub chain_id_required: bool,
    /// The CAIP-2 chain identifier rules match against (e.g.
    /// `"stellar:testnet"`).
    ///
    /// The dispatch site sets it from the profile's chain, so a call cannot
    /// select the rules of another chain. The empty string that
    /// [`ToolDescriptor::from_registration`] leaves matches only rules for every
    /// chain.
    pub chain_id: String,
    /// The declared value shape of the tool.
    pub value_kind: ToolValueKind,
}

/// The policy annotations of one MCP tool, collected at link time.
///
/// `#[mcp_tool_item(...)]` submits one record per tool, and the MCP server
/// builds its tool registry from them at start. The name and the hints must
/// equal those of the tool's `#[tool(...)]` attribute: the policy decides on
/// this record, and the client sees the other one.
#[derive(Debug, Clone, Copy)]
pub struct McpToolRegistration {
    /// The registered MCP tool name.
    pub name: &'static str,
    /// Whether the tool carries `destructiveHint: true`.
    pub destructive_hint: bool,
    /// Whether the tool carries `readOnlyHint: true`.
    pub read_only_hint: bool,
    /// Whether the call must name a CAIP-2 `chain_id`; see
    /// [`ToolDescriptor::chain_id_required`].
    pub chain_id_required: bool,
    /// The declared value shape; [`ToolValueKind::ReadOnly`] when the annotation
    /// omits it.
    pub value_kind: ToolValueKind,
}

inventory::collect!(McpToolRegistration);

impl ToolDescriptor {
    /// Copies the annotations of `reg` and leaves `chain_id` empty.
    ///
    /// The caller sets `chain_id` before an evaluation.
    #[must_use]
    pub fn from_registration(reg: &McpToolRegistration) -> Self {
        Self {
            name: reg.name.to_owned(),
            destructive_hint: reg.destructive_hint,
            read_only_hint: reg.read_only_hint,
            chain_id_required: reg.chain_id_required,
            chain_id: String::new(),
            value_kind: reg.value_kind,
        }
    }
}

/// What an engine decides about one tool call.
///
/// A denial is a successful evaluation. An `Err(PolicyError)` means that the
/// engine could not decide, and the caller refuses the call.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Decision {
    /// The tool call is permitted to proceed.
    Allow,
    /// The tool call is denied for the given reason.
    Deny(DenyReason),
    /// The tool call needs the operator's approval before it proceeds.
    RequireApproval(ApprovalRequest),
}

/// Why a call is denied, as a stable code plus the facts of the refusal.
///
/// # Redaction
///
/// [`Self::CounterpartyDenied`], [`Self::Sep10SessionMissing`], and
/// [`Self::Sep45SessionMissing`] carry whole account identifiers, also in
/// their serialized form. [`Self::explanation`] shortens them to the first and
/// last five characters, so a client gets that text.
///
/// # Examples
///
/// ```
/// use stellar_agent_core::policy::DenyReason;
///
/// // An operator's deny rule and the default deny have different codes.
/// assert_eq!(DenyReason::ExplicitRuleDeny.code(), "explicit_rule_deny");
/// assert_eq!(DenyReason::NoMatchingRule.code(), "no_matching_rule");
/// ```
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub enum DenyReason {
    /// A value leg names an asset outside the signed allowlist.
    AssetNotAllowlisted,
    /// The per-transaction amount cap was exceeded.
    PerTxCapExceeded {
        /// Asset code or canonical identifier (e.g. `"XLM"` or
        /// `"USDC:GA5ZSE…"`).
        asset: String,
        /// The configured maximum in stroops.
        ///
        /// Amounts are `i128` because a token quantity can exceed `i64::MAX`. They
        /// serialize as decimal strings, since a JSON number loses that precision in
        /// many readers.
        #[serde(with = "crate::wire_stroops::i128")]
        max_stroops: i128,
        /// The attempted transfer amount in stroops.
        #[serde(with = "crate::wire_stroops::i128")]
        attempted_stroops: i128,
    },
    /// A per-transaction debit sum exceeds i128 and every representable cap.
    /// Uses the same refusal code as [`Self::PerTxCapExceeded`].
    PerTxCapOverflow {
        /// The configured asset identifier.
        asset: String,
        /// The exceeded cap.
        #[serde(with = "crate::wire_stroops::i128")]
        max_stroops: i128,
    },
    /// The debit total is above the rule's `approval_above` threshold.
    ///
    /// The V1 engine turns this reason into [`Decision::RequireApproval`].
    ApprovalAboveExceeded {
        /// The configured asset identifier.
        asset: String,
        /// The approval threshold, serialized as a decimal string.
        #[serde(with = "crate::wire_stroops::i128")]
        max_stroops: i128,
        /// The attempted debit total, serialized as a decimal string.
        #[serde(with = "crate::wire_stroops::i128")]
        attempted_stroops: i128,
    },
    /// A debit sum above i128 exceeds the `approval_above` threshold.
    /// Uses the same refusal code as [`Self::ApprovalAboveExceeded`].
    ApprovalAboveOverflow {
        /// The configured asset identifier.
        asset: String,
        /// The exceeded threshold.
        #[serde(with = "crate::wire_stroops::i128")]
        max_stroops: i128,
    },
    /// The per-period aggregate cap was exceeded.
    PerPeriodCapExceeded {
        /// Asset code or canonical identifier.
        asset: String,
        /// Human-readable window description (e.g. `"1d"`).
        window: String,
        /// The configured maximum for the period in stroops.
        #[serde(with = "crate::wire_stroops::i128")]
        max_stroops: i128,
        /// The attempted transfer amount in stroops.
        #[serde(with = "crate::wire_stroops::i128")]
        attempted_stroops: i128,
        /// Accumulated spend in the current window in stroops.
        #[serde(with = "crate::wire_stroops::i128")]
        period_used_stroops: i128,
    },
    /// A period sum exceeds i128, so no exact usage total can be reported.
    /// Uses the same refusal code as [`Self::PerPeriodCapExceeded`].
    PerPeriodCapOverflow {
        /// The configured asset identifier.
        asset: String,
        /// The configured window label.
        window: String,
        /// The exceeded cap.
        #[serde(with = "crate::wire_stroops::i128")]
        max_stroops: i128,
    },
    /// An unlisted debit sum exceeds i128 and every representable bound.
    /// Uses the same refusal code as [`Self::UnlistedBudgetExceeded`].
    UnlistedBudgetOverflow {
        /// The configured asset identifier.
        asset: String,
        /// The exceeded budget bound.
        bound: UnlistedBound,
        /// The exceeded cap.
        #[serde(with = "crate::wire_stroops::i128")]
        max_stroops: i128,
    },
    /// The rate-limit (calls per window) was exceeded.
    RateLimitExceeded {
        /// Human-readable window description (e.g. `"1h"`).
        window: String,
        /// The configured maximum calls per window.
        max_calls: u32,
        /// The number of calls observed in the current window.
        calls_in_window: u32,
    },
    /// A counterparty was not on the allowlist.
    CounterpartyDenied {
        /// The tag of the counterparty kind that failed, from
        /// [`crate::policy::v1::criteria::counterparty_allowlist::CounterpartyKind::tag`].
        kind: String,
        /// The whole destination or issuer strkey, lowercase domain, or diagnostic
        /// text; empty when unavailable.
        value: String,
    },
    /// The operation would leave the account below what the network does not
    /// let it spend, its minimum reserve and its selling liabilities, plus any
    /// configured margin.
    MinimumReserveBreached {
        /// Required reserve in stroops: the observed account reserve, sponsorship
        /// included, and the selling liabilities, plus newly opened subentry reserves
        /// and any configured margin.
        #[serde(with = "crate::wire_stroops::i128")]
        reserve_required_stroops: i128,
        /// Current account balance in stroops.
        #[serde(with = "crate::wire_stroops::i128")]
        balance_stroops: i128,
    },
    /// The owner key was rotated after the policy was signed.
    OwnerSignatureStale {
        /// ISO-8601 UTC timestamp of the key rotation event.
        rotated_at: String,
    },
    /// No rule matched the tool call, and an unmatched call is denied.
    NoMatchingRule,
    /// A rule with `decision = "deny"` matched the call.
    ///
    /// Separate from [`Self::NoMatchingRule`], so the operator can tell a
    /// written refusal from a missing rule.
    ExplicitRuleDeny,
    /// The allowlist names a counterparty kind this engine does not evaluate,
    /// such as `SEP10_IDENTITY` or `ONE_TIME_ADDRESS`.
    CounterpartyKindUnsupported {
        /// The unsupported kind tag.
        kind: String,
    },
    /// The recorded spending state cannot be evaluated against the rule, for
    /// example because an entry is dated beyond the clock-skew tolerance.
    EvaluationError {
        /// Diagnostic without secrets.
        detail: String,
    },

    /// A value criterion in the matched rule cannot size the call.
    ///
    /// Applies to a value-moving call whose effects no caller resolved, and to an
    /// opaque-signing call under a rule without `allow_opaque_signing`. A
    /// forgotten value is therefore denied instead of passing the caps.
    UnsizableValueEffect {
        /// The tool name and why the call cannot be sized, without secrets.
        detail: String,
    },

    /// The number of inner invocations in a multicall bundle exceeded the cap.
    ///
    /// Wire code: `policy.deny.inner_invocation_count_cap_exceeded`.
    InnerInvocationCountCapExceeded {
        /// The configured maximum number of inner invocations.
        max: u32,
        /// The actual number of inner invocations in the bundle.
        attempted: u32,
    },

    /// The aggregate transfer amount across a multicall bundle exceeded the cap.
    ///
    /// Wire code: `policy.deny.bundle_aggregate_cap_exceeded`.
    BundleAggregateCapExceeded {
        /// The asset filter for the cap, or `None` for a cross-asset cap.
        asset: Option<String>,
        /// The configured maximum aggregate amount.
        max: i128,
        /// The actual aggregate sum of matching `TokenTransfer` inners.
        sum: i128,
    },

    /// A multicall bundle contains an inner operation with an unrecognised ABI
    /// shape (`InnerOpDescriptor::Generic`).
    ///
    /// Wire code: `policy.deny.bundle_contains_generic_kind`.
    BundleContainsGenericKind {
        /// The index of the first Generic inner in the bundle.
        inner_index: u32,
    },

    /// An inner operation within a multicall bundle was denied.
    ///
    /// This is the outer-wrapper variant produced by
    /// [`crate::policy::v1::PolicyEngineV1::evaluate_bundle`] when an inner
    /// operation's per-inner evaluation returns a deny.
    ///
    /// Wire code: `policy.deny.bundle_denied`.
    BundleDenied {
        /// The index of the inner that was denied.
        inner_index: u32,
        /// The deny reason produced by the inner's criterion evaluation.
        deny_reason: Box<DenyReason>,
    },

    /// The proposed signer set did not satisfy the declared quorum.
    ///
    /// Wire code: `policy.deny.quorum_not_satisfied`.
    ///
    /// Produced by `quorum_satisfied::QuorumSatisfiedCriterion` when
    /// `ctx.quorum.groups_short_by()` returns a non-empty slice.
    QuorumNotSatisfied {
        /// Names of the signer groups whose threshold was not met.
        ///
        /// For `Combinator::And`: the subset of groups that failed.
        /// For `Combinator::Or`: all group names (none was satisfied).
        groups_short_by: Vec<String>,
        /// Human-readable combinator label (`"And"` or `"Or"`).
        combinator: String,
    },

    /// The on-chain `home_domain` of the destination has no live binding in the
    /// counterparty cache. `counterparty refresh` renews the binding.
    HomeDomainNotResolved {
        /// The `home_domain` of the destination account, in full: it is public
        /// on-chain metadata.
        home_domain: String,
    },

    /// The account has no active SEP-10 session at the evaluation instant.
    ///
    /// A missing session view is [`PolicyError::CriterionEvaluationFailed`]
    /// instead.
    Sep10SessionMissing {
        /// The whole G-strkey of the account.
        account_id: String,
    },

    /// No active SEP-45 session exists for the given contract account.
    ///
    /// Wire code: `policy.deny.sep45.session_missing`.
    ///
    /// Produced by `sep45_session_active::Sep45SessionActiveCriterion`
    /// when `ctx.sep45_sessions.is_active(contract_id, now_unix)` returns
    /// `false`. The shipped CLI and MCP server pass no session view, so there
    /// the criterion returns [`PolicyError::CriterionEvaluationFailed`] instead
    /// and the call is refused.
    ///
    /// The `contract_id` field carries the C-strkey of the contract account
    /// whose session is missing. [`Self::explanation`] shortens it.
    Sep45SessionMissing {
        /// The C-strkey of the contract account whose SEP-45 session was not
        /// found or has expired.
        contract_id: String,
    },

    /// The call would exceed the total allocation of the signed policy.
    ///
    /// Time never releases the allocation; only a re-signed policy starts
    /// another.
    TotalBudgetExhausted {
        /// The configured asset identifier.
        asset: String,
        /// The total allocation, serialized as a decimal string.
        #[serde(with = "crate::wire_stroops::i128")]
        max_stroops: i128,
        /// The allocation minus its use before this call, floored at zero and
        /// serialized as a decimal string.
        #[serde(with = "crate::wire_stroops::i128")]
        remaining_stroops: i128,
    },

    /// A payment to an unlisted recipient exceeds one bound of the unlisted
    /// budget. The payload names no recipient.
    UnlistedBudgetExceeded {
        /// The configured budget asset identifier.
        asset: String,
        /// The bound the call exceeds.
        bound: UnlistedBound,
        /// The exceeded bound, serialized as a decimal string.
        #[serde(with = "crate::wire_stroops::i128")]
        max_stroops: i128,
        /// The attempted debit total, serialized as a decimal string.
        #[serde(with = "crate::wire_stroops::i128")]
        attempted_stroops: i128,
    },

    /// A payment to a bound destination lacks the memo its binding requires.
    ///
    /// The payload carries the required memo kind only, never a destination or a
    /// memo value.
    MemoBindingMismatch {
        /// The required memo kind: `text`, `id`, `hash`, `return`, or `any`.
        kind: String,
    },

    /// The call would leave the operating balance below the signed floor.
    AccountFloorRefused {
        /// The signed floor, serialized as a decimal string.
        #[serde(with = "crate::wire_stroops::i128")]
        min_stroops: i128,
        /// The balance left after reservations, the debit, and the fee,
        /// serialized as a decimal string.
        #[serde(with = "crate::wire_stroops::i128")]
        balance_after_stroops: i128,
    },
    /// The floor check has no usable account observation, reservation sum, or
    /// balance.
    AccountUnread,
    /// The account observation is older than the floor admits.
    AccountStale {
        /// The observation age in milliseconds.
        age_ms: u64,
    },
    /// The account observation is too old for the accounting window, only
    /// because its close-time floor precedes the start of the window's native
    /// coverage plus 300 seconds.
    ///
    /// Code and serialized form are those of [`Self::AccountUnread`], so the
    /// serialized form leaves the seconds out. [`Self::retry_hint`] tells the
    /// client to repeat the operation.
    // Serde takes an `untagged` variant only at the end of the enum.
    #[serde(untagged, serialize_with = "serialize_as_account_unread")]
    AccountCoveragePending {
        /// The estimated wait in seconds until an observation is new enough.
        retry_after_seconds: u64,
    },
}

/// Gives [`DenyReason::AccountCoveragePending`] the serialized form of
/// [`DenyReason::AccountUnread`].
fn serialize_as_account_unread<S: serde::Serializer>(
    _retry_after_seconds: &u64,
    serializer: S,
) -> Result<S::Ok, S::Error> {
    serde::Serialize::serialize(&DenyReason::AccountUnread, serializer)
}

/// The bound of an unlisted-recipient budget a call exceeds.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum UnlistedBound {
    /// The per-transaction bound.
    PerTx,
    /// The rolling-window bound.
    PerPeriod,
}

impl UnlistedBound {
    /// Returns the wire label, `per_tx` or `per_period`.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::PerTx => "per_tx",
            Self::PerPeriod => "per_period",
        }
    }
}

impl DenyReason {
    /// Returns the reason's own code, without the `policy.deny.` prefix.
    ///
    /// Report [`Self::wire_code`] to a client. The account refusals
    /// ([`Self::AccountFloorRefused`], [`Self::AccountUnread`],
    /// [`Self::AccountCoveragePending`], [`Self::AccountStale`]) return their
    /// whole `account.*` code here, because they depend on an account read and
    /// not on the policy alone.
    ///
    /// # Examples
    ///
    /// ```
    /// use stellar_agent_core::policy::DenyReason;
    ///
    /// assert_eq!(DenyReason::NoMatchingRule.code(), "no_matching_rule");
    /// assert_eq!(DenyReason::AccountUnread.code(), "account.unread");
    /// ```
    #[must_use]
    pub fn code(&self) -> &'static str {
        match self {
            Self::AssetNotAllowlisted => "asset_not_allowlisted",
            Self::PerTxCapExceeded { .. } | Self::PerTxCapOverflow { .. } => "per_tx_cap_exceeded",
            Self::ApprovalAboveExceeded { .. } | Self::ApprovalAboveOverflow { .. } => {
                "approval_above_exceeded"
            }
            Self::PerPeriodCapExceeded { .. } | Self::PerPeriodCapOverflow { .. } => {
                "per_period_cap_exceeded"
            }
            Self::RateLimitExceeded { .. } => "rate_limit_exceeded",
            Self::CounterpartyDenied { .. } => "counterparty_denied",
            Self::MinimumReserveBreached { .. } => "minimum_reserve_breached",
            Self::OwnerSignatureStale { .. } => "owner_signature_stale",
            Self::NoMatchingRule => "no_matching_rule",
            Self::CounterpartyKindUnsupported { .. } => "counterparty_kind_unsupported",
            Self::EvaluationError { .. } => "evaluation_error",
            Self::UnsizableValueEffect { .. } => "unsizable_value_effect",
            Self::ExplicitRuleDeny => "explicit_rule_deny",
            Self::InnerInvocationCountCapExceeded { .. } => "inner_invocation_count_cap_exceeded",
            Self::BundleAggregateCapExceeded { .. } => "bundle_aggregate_cap_exceeded",
            Self::BundleContainsGenericKind { .. } => "bundle_contains_generic_kind",
            Self::BundleDenied { .. } => "bundle_denied",
            Self::QuorumNotSatisfied { .. } => "quorum_not_satisfied",
            Self::HomeDomainNotResolved { .. } => "home_domain_not_resolved",
            Self::Sep10SessionMissing { .. } => "sep10.session_missing",
            Self::Sep45SessionMissing { .. } => "sep45.session_missing",
            Self::TotalBudgetExhausted { .. } => "total_budget_exhausted",
            Self::UnlistedBudgetExceeded { .. } | Self::UnlistedBudgetOverflow { .. } => {
                "unlisted_budget_exceeded"
            }
            Self::MemoBindingMismatch { .. } => "memo_binding_mismatch",
            Self::AccountFloorRefused { .. } => "account.floor_refused",
            Self::AccountUnread | Self::AccountCoveragePending { .. } => "account.unread",
            Self::AccountStale { .. } => "account.stale",
        }
    }

    /// Returns the code a client receives: `policy.deny.` plus [`Self::code`], or
    /// the unchanged `account.*` code of an account refusal.
    ///
    /// # Examples
    ///
    /// ```
    /// use stellar_agent_core::policy::DenyReason;
    ///
    /// assert_eq!(
    ///     DenyReason::NoMatchingRule.wire_code(),
    ///     "policy.deny.no_matching_rule"
    /// );
    /// assert_eq!(DenyReason::AccountUnread.wire_code(), "account.unread");
    /// ```
    #[must_use]
    pub fn wire_code(&self) -> &'static str {
        match self {
            Self::AssetNotAllowlisted => "policy.deny.asset_not_allowlisted",
            Self::PerTxCapExceeded { .. } | Self::PerTxCapOverflow { .. } => {
                "policy.deny.per_tx_cap_exceeded"
            }
            Self::ApprovalAboveExceeded { .. } | Self::ApprovalAboveOverflow { .. } => {
                "policy.deny.approval_above_exceeded"
            }
            Self::PerPeriodCapExceeded { .. } | Self::PerPeriodCapOverflow { .. } => {
                "policy.deny.per_period_cap_exceeded"
            }
            Self::RateLimitExceeded { .. } => "policy.deny.rate_limit_exceeded",
            Self::CounterpartyDenied { .. } => "policy.deny.counterparty_denied",
            Self::MinimumReserveBreached { .. } => "policy.deny.minimum_reserve_breached",
            Self::OwnerSignatureStale { .. } => "policy.deny.owner_signature_stale",
            Self::NoMatchingRule => "policy.deny.no_matching_rule",
            Self::CounterpartyKindUnsupported { .. } => "policy.deny.counterparty_kind_unsupported",
            Self::EvaluationError { .. } => "policy.deny.evaluation_error",
            Self::UnsizableValueEffect { .. } => "policy.deny.unsizable_value_effect",
            Self::ExplicitRuleDeny => "policy.deny.explicit_rule_deny",
            Self::InnerInvocationCountCapExceeded { .. } => {
                "policy.deny.inner_invocation_count_cap_exceeded"
            }
            Self::BundleAggregateCapExceeded { .. } => "policy.deny.bundle_aggregate_cap_exceeded",
            Self::BundleContainsGenericKind { .. } => "policy.deny.bundle_contains_generic_kind",
            Self::BundleDenied { .. } => "policy.deny.bundle_denied",
            Self::QuorumNotSatisfied { .. } => "policy.deny.quorum_not_satisfied",
            Self::HomeDomainNotResolved { .. } => "policy.deny.home_domain_not_resolved",
            Self::Sep10SessionMissing { .. } => "policy.deny.sep10.session_missing",
            Self::Sep45SessionMissing { .. } => "policy.deny.sep45.session_missing",
            Self::TotalBudgetExhausted { .. } => "policy.deny.total_budget_exhausted",
            Self::UnlistedBudgetExceeded { .. } | Self::UnlistedBudgetOverflow { .. } => {
                "policy.deny.unlisted_budget_exceeded"
            }
            Self::MemoBindingMismatch { .. } => "policy.deny.memo_binding_mismatch",
            Self::AccountFloorRefused { .. } => "account.floor_refused",
            Self::AccountUnread | Self::AccountCoveragePending { .. } => "account.unread",
            Self::AccountStale { .. } => "account.stale",
        }
    }

    /// Returns the end of a refusal message that says when to repeat the
    /// operation, or an empty string for every reason other than
    /// [`Self::AccountCoveragePending`].
    #[must_use]
    pub fn retry_hint(&self) -> String {
        match self {
            Self::AccountCoveragePending {
                retry_after_seconds,
            } => format!("; repeat the operation after about {retry_after_seconds} seconds"),
            _ => String::new(),
        }
    }
}

/// What the operator is asked to approve, and for how long.
///
/// [`crate::policy::v1::PolicyEngineV1`] leaves `nonce` empty. The simulate
/// handler persists the pending approval and names it.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct ApprovalRequest {
    /// Unique nonce identifying the pending approval.
    pub nonce: String,
    /// How long the approval stays open, in seconds.
    pub ttl_seconds: u32,
    /// Text shown to the operator, from the rule's `reason` key or an escalating
    /// criterion. Never a trust input.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    /// Loopback page for the operator's browser; see
    /// [`Self::with_approval_url`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub approval_url: Option<String>,
}

impl ApprovalRequest {
    /// Constructs a request without a reason or a URL.
    #[must_use]
    pub fn new(nonce: String, ttl_seconds: u32) -> Self {
        Self {
            nonce,
            ttl_seconds,
            reason: None,
            approval_url: None,
        }
    }

    /// Sets the text shown to the operator.
    #[must_use]
    pub fn with_reason(mut self, reason: String) -> Self {
        self.reason = Some(reason);
        self
    }

    /// Sets the approval page to open in the operator's browser.
    ///
    /// Only a loopback URL is accepted, so the approval ceremony cannot be sent
    /// to another host.
    ///
    /// # Errors
    ///
    /// Returns [`ApprovalError::Invalid`] if the URL is not an HTTP URL on
    /// `127.0.0.1` or `localhost`, does not carry an explicit port, or its path
    /// does not start with `/approve/` or `/register/`.
    ///
    /// # Examples
    ///
    /// ```
    /// use stellar_agent_core::policy::ApprovalRequest;
    ///
    /// # fn example() -> Result<(), stellar_agent_core::approval::ApprovalError> {
    /// let req = ApprovalRequest::new("nonce-1".into(), 60).with_approval_url(
    ///     "http://127.0.0.1:54321/approve/nonce-1".into(),
    /// )?;
    /// assert_eq!(
    ///     req.approval_url.as_deref(),
    ///     Some("http://127.0.0.1:54321/approve/nonce-1"),
    /// );
    /// # Ok(()) }
    /// ```
    pub fn with_approval_url(mut self, url: String) -> Result<Self, ApprovalError> {
        validate_approval_url(&url)?;
        self.approval_url = Some(url);
        Ok(self)
    }
}

fn validate_approval_url(candidate: &str) -> Result<(), ApprovalError> {
    let parsed = url::Url::parse(candidate).map_err(|e| ApprovalError::Invalid {
        reason: format!("approval_url must be a valid URL: {e}"),
    })?;

    if parsed.scheme() != "http" {
        return Err(ApprovalError::Invalid {
            reason: "approval_url scheme must be http".to_owned(),
        });
    }

    let Some(host) = parsed.host_str() else {
        return Err(ApprovalError::Invalid {
            reason: "approval_url host is required".to_owned(),
        });
    };
    if host != "127.0.0.1" && !host.eq_ignore_ascii_case("localhost") {
        return Err(ApprovalError::Invalid {
            reason: "approval_url host must be 127.0.0.1 or localhost".to_owned(),
        });
    }

    if parsed.port().is_none() {
        return Err(ApprovalError::Invalid {
            reason: "approval_url port is required".to_owned(),
        });
    }

    let path = parsed.path();
    if !path.starts_with("/approve/") && !path.starts_with("/register/") {
        return Err(ApprovalError::Invalid {
            reason: "approval_url path must start with /approve/ or /register/".to_owned(),
        });
    }

    Ok(())
}

/// Startup advisory code for a v1 policy with no transaction-status tool rule.
pub const TRANSACTION_STATUS_UNMATCHED_ADVISORY_CODE: &str = "policy.transaction_status_unmatched";

/// Why a signed policy does not load, or why an engine cannot decide a call.
///
/// A denial is not an error; see [`Decision`]. No variant's text carries key
/// material.
#[derive(Debug, Clone, thiserror::Error)]
#[non_exhaustive]
pub enum PolicyError {
    /// The latest reset already consumed this request id.
    #[error(
        "policy.reset_consent_replayed: the latest reset consent already consumes this request id"
    )]
    ResetConsentReplayed,
    /// The profile selects an engine that the signed policy does not authorize.
    #[error(
        "policy.engine_selection_unsigned: the engine selection '{selection}' lacks matching owner authorization in the signed policy"
    )]
    EngineSelectionUnsigned {
        /// The engine selected by the profile.
        selection: &'static str,
    },
    /// A protections table appeared in the policy of a profile with standard protections.
    #[error(
        "policy.protections_table_on_standard: a standard testnet profile takes no [protections] \
         or [mainnet] table; remove the table from the policy"
    )]
    ProtectionsTableOnStandard,
    /// The protections table is absent on a protected non-mainnet profile, or
    /// its `chain` key disagrees with the profile's chain.
    #[error(
        "policy.protections_chain_mismatch: the protections table must carry chain = \"{expected}\""
    )]
    ProtectionsChainMismatch {
        /// The CAIP-2 chain identifier the profile requires.
        expected: &'static str,
    },
    /// The policy predates the installation's pin.
    #[error(
        "policy.sequence_rollback: this rules file is older than the last one that this wallet \
         accepted, or it is a version 1 file without a sequence number. Put the newest signed file \
         back. If it is lost, check every limit and recipient in this file, then sign it as \
         version 2"
    )]
    SequenceRollback,
    /// Equal sequences name different bodies or owners.
    #[error(
        "policy.sequence_fork: this rules file has the same sequence number as the last one that \
         this wallet accepted, but other content or another owner. Put the accepted file back, or \
         check this one and sign it again"
    )]
    SequenceFork,
    /// An enabled installation has no policy pin, or a compare-only load
    /// finds a pin entry in the keyring without its policy-state lock file.
    /// That pin exists: a [`v1::verified::PinMode::Advance`] load in an
    /// existing window-state directory recreates the lock file and compares
    /// the pin.
    ///
    /// The remedy depends on which record is missing, so the text names the
    /// command that finds out. It refuses a profile without protections, so the
    /// text names it for a protected one only. That command itself, and a caller
    /// that knows the state, give their own text.
    #[error(
        "policy.pin_absent: the wallet has no usable record of the rules file that it accepted \
         last, although this profile has used signed rules before. The record or its lock file was \
         lost. For a protected profile, \"stellar-agent profile enable-protections --profile \
         NAME --check\" says which one and what to do"
    )]
    PinAbsent,
    /// A new owner has no statement from the pinned owner.
    #[error(
        "policy.owner_rotation_required: another owner key signed this rules file, and it holds no \
         confirmation by the previous owner. \"{ENROLL_OWNER_KEY_HELP_COMMAND}\" describes how to \
         change the owner"
    )]
    OwnerRotationRequired,
    /// The rotation statement does not authorize this owner and body.
    #[error(
        "policy.owner_rotation_invalid: the confirmation by the previous owner does not verify for \
         this rules file and this owner key. \"{ENROLL_OWNER_KEY_HELP_COMMAND}\" describes how to \
         change the owner"
    )]
    OwnerRotationInvalid,
    /// The window-state lock remained held through the retry window.
    #[error("policy.state_lock_busy")]
    StateLockBusy,
    /// The lock file or its directory could not be opened or created, or the
    /// lock attempt failed for a reason other than contention.
    #[error("policy.state_lock_io: {kind:?}")]
    StateLockIo {
        /// The classified I/O failure.
        kind: std::io::ErrorKind,
    },
    /// A policy with a protections table omits a restriction that
    /// [`v1::protected_minimum`] requires.
    #[error("policy.protected_minimum_unmet: requirement={requirement}, rule={rule:?}")]
    ProtectedMinimumUnmet {
        /// The failed requirement.
        requirement: &'static str,
        /// Zero-based rule index for a rule requirement.
        rule: Option<usize>,
    },
    /// The installation's policy pin could not be read, parsed, or written, or
    /// the pin is absent and the enablement nonce could not be read.
    #[error("policy.pin_unusable: {detail}")]
    PinUnusable {
        /// The failed operation, without the pin or nonce value.
        detail: String,
    },
    /// The owner key came from the test-only public-key file, and the policy must
    /// meet the protected minimum.
    ///
    /// Only the keyring's owner entry verifies a policy that can authorize
    /// protected writes.
    #[error("policy.engine_unavailable: test_owner_key")]
    TestOwnerKeyRefused,
    /// [`NoopPolicyEngine`] was asked for a destructive tool on a protected
    /// profile.
    #[error(
        "policy engine not implemented for {} (policy.engine_required)",
        if chain.is_mainnet() {
            "mainnet destructive tools; configure a full policy engine to enable mainnet writes"
        } else {
            "destructive tools on a protected profile; configure a full policy engine"
        }
    )]
    NotImplemented {
        /// The chain of the profile, which selects the wording.
        chain: crate::profile::caip2::Caip2,
    },

    /// The policy file could not be read.
    #[error("policy file load failed: {detail}")]
    PolicyFileLoadFailed {
        /// The file name and the I/O error, without the directory, so the message
        /// does not disclose the layout of the host.
        detail: String,
    },

    /// The policy body is not valid TOML or breaks a rule of the schema.
    #[error("policy file parse failed: {detail}")]
    PolicyFileParseFailed {
        /// The broken rule, or the position of a TOML failure (see
        /// [`PolicyError::toml_syntax`]).
        detail: String,
    },

    /// The protections table lacks all four installation bindings.
    #[error(
        "policy.protections_unbound: this rules file is not bound to this installation yet. \
         \"{}\" binds and signs it",
        crate::profile::name::enable_protections_command("NAME")
    )]
    ProtectionsUnbound,

    /// The owner signature on the policy file does not verify.
    ///
    /// Verification cannot tell a changed file from a signature by another key,
    /// so the message names both causes.
    #[error(
        "the policy file of profile {profile} does not match its owner signature: it changed \
         after it was signed, or the signature is not from the enrolled owner key; the owner \
         reads the file, corrects what does not belong there, and signs it again with `{}`",
        crate::profile::name::sign_policy_command(.profile)
    )]
    OwnerSignatureInvalid {
        /// The profile name whose owner key was used for verification.
        profile: String,
    },

    /// The keyring does not contain an owner key for the given profile.
    #[error("missing owner key in keyring for profile {profile}")]
    MissingOwnerKey {
        /// The profile name whose owner key is absent.
        profile: String,
    },

    /// The policy scope could not be resolved.
    #[error("scope resolution failed: {detail}")]
    ScopeResolutionFailed {
        /// Diagnostic without secrets.
        detail: String,
    },

    /// A criterion could not decide, for example because the caller supplied no
    /// view it needs.
    #[error("criterion evaluation failed: {detail}")]
    CriterionEvaluationFailed {
        /// Diagnostic without secrets.
        detail: String,
    },

    /// An unlisted or native amount, fee, or aggregate exceeds its accounting
    /// range, so the evaluation refuses.
    #[error("the policy accounting sum overflows")]
    AccountingOverflow,

    /// An accounting contributor is negative, or a required native fee is
    /// missing or malformed, so the evaluation refuses.
    #[error("a policy accounting amount or fee is invalid")]
    AccountingInvalid,

    /// The evaluation reached a state its own invariants exclude, or the engine
    /// does not support the requested evaluation.
    #[error("policy internal error: {detail}")]
    Internal {
        /// Diagnostic without secrets.
        detail: String,
    },
}

impl From<pin::PinError> for PolicyError {
    /// A refused pin operation is `policy.pin_unusable` with the refusal's
    /// rendering, which never carries the pin value.
    fn from(error: pin::PinError) -> Self {
        Self::PinUnusable {
            detail: error.to_string(),
        }
    }
}

/// Returns the detail of a policy body that is not valid TOML: the line and
/// column of the failure, or `position unknown`.
///
/// The `Display` of the parser's error prints the offending line, which can
/// hold a credential, so callers use this text instead.
#[must_use]
pub fn toml_syntax_detail(raw: &str, error: &toml_edit::TomlError) -> String {
    format!(
        "not valid TOML: {}",
        crate::profile::toml_diagnostic::toml_error_position(
            raw,
            error.span().map(|span| span.start)
        )
    )
}

impl PolicyError {
    /// Refuses a policy body that is not valid TOML, with
    /// [`toml_syntax_detail`] as its detail.
    #[must_use]
    pub fn toml_syntax(raw: &str, error: &toml_edit::TomlError) -> Self {
        Self::PolicyFileParseFailed {
            detail: toml_syntax_detail(raw, error),
        }
    }

    /// Returns the stable wire code, `policy.` prefix included.
    ///
    /// The MCP dispatch gate reports only the accounting codes of a failed
    /// evaluation unchanged. It reports every other failed evaluation as
    /// `policy.engine_required`.
    #[must_use]
    pub fn wire_code(&self) -> &'static str {
        match self {
            Self::ProtectionsTableOnStandard => "policy.protections_table_on_standard",
            Self::ProtectionsChainMismatch { .. } => "policy.protections_chain_mismatch",
            Self::EngineSelectionUnsigned { .. } => "policy.engine_selection_unsigned",
            Self::ResetConsentReplayed => "policy.reset_consent_replayed",
            Self::SequenceRollback => "policy.sequence_rollback",
            Self::PinAbsent => "policy.pin_absent",
            Self::OwnerRotationRequired => "policy.owner_rotation_required",
            Self::OwnerRotationInvalid => "policy.owner_rotation_invalid",
            Self::SequenceFork => "policy.sequence_fork",
            Self::StateLockBusy => "policy.state_lock_busy",
            Self::StateLockIo { .. } => "policy.state_lock_io",
            Self::ProtectedMinimumUnmet { .. } => "policy.protected_minimum_unmet",
            Self::PinUnusable { .. } => "policy.pin_unusable",
            Self::TestOwnerKeyRefused => "policy.engine_unavailable",
            Self::NotImplemented { .. } => "policy.engine_required",
            Self::PolicyFileLoadFailed { .. } => "policy.policy_file_load_failed",
            Self::PolicyFileParseFailed { .. } => "policy.policy_file_parse_failed",
            Self::ProtectionsUnbound => "policy.protections_unbound",
            Self::OwnerSignatureInvalid { .. } => "policy.owner_signature_invalid",
            Self::MissingOwnerKey { .. } => "policy.missing_owner_key",
            Self::ScopeResolutionFailed { .. } => "policy.scope_resolution_failed",
            Self::CriterionEvaluationFailed { .. } => "policy.criterion_evaluation_failed",
            Self::AccountingOverflow => "policy.accounting_overflow",
            Self::AccountingInvalid => "policy.accounting_invalid",
            Self::Internal { .. } => "policy.internal",
        }
    }
}

/// Decides tool calls at the dispatch gates.
///
/// A gate evaluates through [`PolicyEngine::evaluate_in_snapshot`] or one of
/// the `evaluate*` methods and refuses the call on every `Err`.
///
/// # Implementing
///
/// The defaults fit an engine that neither sizes value nor holds window
/// state. An engine that does either overrides the methods whose default
/// ignores the value or refuses.
///
/// # Errors
///
/// A denial is `Ok(Decision::Deny(_))`. Methods return [`PolicyError`] when
/// the engine cannot decide.
pub trait PolicyEngine: Send + Sync {
    /// Reports whether the engine accepts opaque signing for `tool`.
    ///
    /// [`v1::PolicyEngineV1`] answers from the first rule that matches `tool`.
    /// [`NoopPolicyEngine`] has no rules and answers `true`. This answers
    /// consent only: the caller still needs the decision of an evaluation.
    fn opaque_signing_opted_in(&self, _tool: &ToolDescriptor) -> bool {
        false
    }

    /// Evaluates against a private window image at its one fixed instant.
    ///
    /// # Errors
    ///
    /// The default refuses an engine that holds window state, because it would
    /// read that state and not `snapshot`. It also refuses a provisional
    /// evaluation without a value. Otherwise it returns the errors of the
    /// evaluation it delegates to.
    fn evaluate_in_snapshot(
        &self,
        inputs: PolicyEvaluationInputs<'_>,
        snapshot: &PolicyEvaluationSnapshot,
    ) -> Result<Evaluation, PolicyError> {
        if self.window_state_store().is_some() {
            return Err(PolicyError::Internal {
                detail: "stateful engine does not support evaluation snapshots".to_owned(),
            });
        }
        if inputs.provisional && inputs.value.is_none() {
            return Err(PolicyError::Internal {
                detail: "provisional snapshot evaluation requires an explicit value".to_owned(),
            });
        }
        match inputs.value {
            Some(value) => {
                let evaluate = if inputs.provisional {
                    Self::evaluate_provisional
                } else {
                    Self::evaluate_with_value_full
                };
                evaluate(
                    self,
                    inputs.tool,
                    inputs.args,
                    inputs.profile,
                    value,
                    inputs.account_view,
                    inputs.identity_view,
                    inputs.counterparty_cache,
                    inputs.sep10_sessions,
                    inputs.sep45_sessions,
                    snapshot.now_ms(),
                )
            }
            None => self.evaluate_full(
                inputs.tool,
                inputs.args,
                inputs.profile,
                inputs.account_view,
                inputs.identity_view,
                inputs.counterparty_cache,
                inputs.sep10_sessions,
                inputs.sep45_sessions,
                snapshot.now_ms(),
            ),
        }
    }

    /// Evaluates whether the tool call is permitted under `profile`.
    ///
    /// Returns the [`Decision`] only. A value-moving dispatch calls
    /// [`Self::evaluate_full`], because its audit row records the effects the
    /// evaluation sized and this method drops them.
    ///
    /// # Arguments
    ///
    /// Each view is `None` when the caller did not read it. In this strict
    /// evaluation, a criterion that needs an absent view refuses.
    ///
    /// - `account_view`: the source account, for the reserve and floor criteria.
    /// - `identity_view`: the account whose `home_domain` is checked. It is not
    ///   part of `account_view`, so a missing home-domain read cannot pass
    ///   unnoticed.
    /// - `counterparty_cache`: a frozen snapshot of the resolved home domains.
    /// - `sep10_sessions`, `sep45_sessions`: the active sessions.
    /// - `now_ms`: the evaluation instant in Unix milliseconds. Every criterion
    ///   reads this one sample and never the clock; a caller without an instant
    ///   of its own takes it from [`policy_now_ms`].
    ///
    /// # Errors
    ///
    /// - [`PolicyError::NotImplemented`]: [`NoopPolicyEngine`] does not decide
    ///   this call.
    /// - The errors of a criterion of [`crate::policy::v1::PolicyEngineV1`], such
    ///   as [`PolicyError::CriterionEvaluationFailed`] for an absent view.
    #[allow(clippy::too_many_arguments)]
    fn evaluate(
        &self,
        tool: &ToolDescriptor,
        args: &serde_json::Value,
        profile: &Profile,
        account_view: Option<&dyn crate::policy::v1::AccountReservesView>,
        identity_view: Option<&dyn crate::policy::v1::AccountIdentityView>,
        counterparty_cache: Option<&dyn crate::policy::v1::CounterpartyCacheView>,
        sep10_sessions: Option<&dyn crate::policy::v1::Sep10SessionView>,
        sep45_sessions: Option<&dyn crate::policy::v1::Sep45SessionView>,
        now_ms: u64,
    ) -> Result<Decision, PolicyError>;

    /// Evaluates a call whose value the caller resolved.
    ///
    /// A handler uses it when the effects cannot appear in `args`, as for a
    /// Soroban call. It resolves the effects and the operation it signs from one
    /// decoded value, so the caps apply to what is signed.
    ///
    /// The default ignores the value. An engine that sizes value overrides it.
    /// Like [`Self::evaluate`], it drops the sized effects; a value-moving
    /// dispatch calls [`Self::evaluate_with_value_full`].
    ///
    /// # Errors
    ///
    /// Same as [`Self::evaluate`].
    #[allow(clippy::too_many_arguments)]
    fn evaluate_with_value(
        &self,
        tool: &ToolDescriptor,
        args: &serde_json::Value,
        profile: &Profile,
        _value: crate::policy::v1::ValueClass,
        account_view: Option<&dyn crate::policy::v1::AccountReservesView>,
        identity_view: Option<&dyn crate::policy::v1::AccountIdentityView>,
        counterparty_cache: Option<&dyn crate::policy::v1::CounterpartyCacheView>,
        sep10_sessions: Option<&dyn crate::policy::v1::Sep10SessionView>,
        sep45_sessions: Option<&dyn crate::policy::v1::Sep45SessionView>,
        now_ms: u64,
    ) -> Result<Decision, PolicyError> {
        self.evaluate(
            tool,
            args,
            profile,
            account_view,
            identity_view,
            counterparty_cache,
            sep10_sessions,
            sep45_sessions,
            now_ms,
        )
    }

    /// Evaluates a call and returns the effects the engine sized with the
    /// decision, so the audit row records what the gate evaluated.
    ///
    /// The default returns no effects.
    ///
    /// # Errors
    ///
    /// Same as [`Self::evaluate`].
    #[allow(clippy::too_many_arguments)]
    fn evaluate_full(
        &self,
        tool: &ToolDescriptor,
        args: &serde_json::Value,
        profile: &Profile,
        account_view: Option<&dyn crate::policy::v1::AccountReservesView>,
        identity_view: Option<&dyn crate::policy::v1::AccountIdentityView>,
        counterparty_cache: Option<&dyn crate::policy::v1::CounterpartyCacheView>,
        sep10_sessions: Option<&dyn crate::policy::v1::Sep10SessionView>,
        sep45_sessions: Option<&dyn crate::policy::v1::Sep45SessionView>,
        now_ms: u64,
    ) -> Result<Evaluation, PolicyError> {
        let decision = self.evaluate(
            tool,
            args,
            profile,
            account_view,
            identity_view,
            counterparty_cache,
            sep10_sessions,
            sep45_sessions,
            now_ms,
        )?;
        Ok(Evaluation {
            decision,
            value_effects: None,
            provisional: false,
            rule_ordinal: None,
        })
    }

    /// Combines [`Self::evaluate_with_value`] and [`Self::evaluate_full`].
    ///
    /// The default returns no effects.
    ///
    /// # Errors
    ///
    /// Same as [`Self::evaluate_with_value`].
    #[allow(clippy::too_many_arguments)]
    fn evaluate_with_value_full(
        &self,
        tool: &ToolDescriptor,
        args: &serde_json::Value,
        profile: &Profile,
        value: crate::policy::v1::ValueClass,
        account_view: Option<&dyn crate::policy::v1::AccountReservesView>,
        identity_view: Option<&dyn crate::policy::v1::AccountIdentityView>,
        counterparty_cache: Option<&dyn crate::policy::v1::CounterpartyCacheView>,
        sep10_sessions: Option<&dyn crate::policy::v1::Sep10SessionView>,
        sep45_sessions: Option<&dyn crate::policy::v1::Sep45SessionView>,
        now_ms: u64,
    ) -> Result<Evaluation, PolicyError> {
        let decision = self.evaluate_with_value(
            tool,
            args,
            profile,
            value,
            account_view,
            identity_view,
            counterparty_cache,
            sep10_sessions,
            sep45_sessions,
            now_ms,
        )?;
        Ok(Evaluation {
            decision,
            value_effects: None,
            provisional: false,
            rule_ordinal: None,
        })
    }

    /// Evaluates a call before its account read, deferring the criteria that need
    /// one.
    ///
    /// An engine that overrides it skips `minimum_reserve` and `balance_floor`
    /// and marks the result [`Evaluation::provisional`]. The other criteria run
    /// as usual, so the first denial or error ends the evaluation. The caller
    /// runs the strict evaluation with a live account read before it signs.
    ///
    /// The default evaluates strictly and returns `provisional = false`.
    ///
    /// # Errors
    ///
    /// Same as [`Self::evaluate_with_value_full`].
    #[allow(clippy::too_many_arguments)]
    fn evaluate_provisional(
        &self,
        tool: &ToolDescriptor,
        args: &serde_json::Value,
        profile: &Profile,
        value: crate::policy::v1::ValueClass,
        account_view: Option<&dyn crate::policy::v1::AccountReservesView>,
        identity_view: Option<&dyn crate::policy::v1::AccountIdentityView>,
        counterparty_cache: Option<&dyn crate::policy::v1::CounterpartyCacheView>,
        sep10_sessions: Option<&dyn crate::policy::v1::Sep10SessionView>,
        sep45_sessions: Option<&dyn crate::policy::v1::Sep45SessionView>,
        now_ms: u64,
    ) -> Result<Evaluation, PolicyError> {
        self.evaluate_with_value_full(
            tool,
            args,
            profile,
            value,
            account_view,
            identity_view,
            counterparty_cache,
            sep10_sessions,
            sep45_sessions,
            now_ms,
        )
    }

    /// Adds a confirmed call to the engine's window state, for every windowed
    /// criterion of the rule that governs the call.
    ///
    /// `value` carries the effects the evaluation returned in
    /// [`Evaluation::value_effects`], never effects derived again from the
    /// arguments. Only the returned effects hold the recipient class, without
    /// which an unlisted budget cannot be sized. The caller persists the
    /// returned entries. Each carries the limit of its bucket, which the durable
    /// reservation write applies again under its own lock.
    ///
    /// The default records nothing.
    ///
    /// # Errors
    ///
    /// Returns the error of the criterion or the state store that cannot record
    /// the call. Entries of earlier criteria can stay in the in-memory store.
    fn record_confirmed(
        &self,
        _tool: &ToolDescriptor,
        _profile: &Profile,
        _value: &crate::policy::v1::ValueClass,
    ) -> Result<Vec<crate::policy::v1::criteria::state_store::WindowEntry>, PolicyError> {
        Ok(Vec::new())
    }

    /// Records like [`Self::record_confirmed`], from the same returned effects,
    /// and states on what basis the entries were sized.
    ///
    /// # Errors
    ///
    /// The default refuses with [`PolicyError::CriterionEvaluationFailed`], so an
    /// engine cannot skip its accounting silently.
    fn record_confirmed_checked(
        &self,
        _tool: &ToolDescriptor,
        _profile: &Profile,
        _value: &v1::ValueClass,
    ) -> Result<v1::SizingOutcome, PolicyError> {
        Err(PolicyError::CriterionEvaluationFailed {
            detail: "checked sizing is unsupported by this engine".into(),
        })
    }

    /// Checks the value rules for a call whose value is unknown and sizes it
    /// without recording it.
    ///
    /// # Errors
    ///
    /// The default refuses with [`PolicyError::CriterionEvaluationFailed`].
    fn size_unvalued_call(
        &self,
        _tool: &ToolDescriptor,
        _profile: &Profile,
        _reason: v1::OpaqueReason,
        _now_ms: u64,
    ) -> Result<v1::SizingOutcome, PolicyError> {
        Err(PolicyError::CriterionEvaluationFailed {
            detail: "checked sizing is unsupported by this engine".into(),
        })
    }

    /// Sizes the count charges of a call that has no value leg.
    ///
    /// # Errors
    ///
    /// The default refuses with [`PolicyError::CriterionEvaluationFailed`].
    fn size_no_value(
        &self,
        _tool: &ToolDescriptor,
        _profile: &Profile,
        _now_ms: u64,
    ) -> Result<v1::CheckedSizing, PolicyError> {
        Err(PolicyError::CriterionEvaluationFailed {
            detail: "checked sizing is unsupported by this engine".into(),
        })
    }

    /// Returns the in-memory window state the engine evaluates, or `None` for an
    /// engine without window state.
    ///
    /// An MCP gate only asks whether the state exists: it evaluates a private
    /// image of the persisted window through
    /// [`PolicyEngine::evaluate_in_snapshot`].
    ///
    /// A process that evaluates this store itself first calls
    /// [`crate::policy::v1::criteria::state_store::PolicyStateStore::clear`] and
    /// then loads the persisted window. A load on top would keep entries that
    /// another process has superseded.
    #[must_use]
    fn window_state_store(
        &self,
    ) -> Option<&crate::policy::v1::criteria::state_store::PolicyStateStore> {
        None
    }
}

/// A [`Decision`] with the facts its caller records.
///
/// It is not `Serialize`, because it stays in the process.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct Evaluation {
    /// The policy decision.
    pub decision: Decision,
    /// The effects the value criteria evaluated, for the audit row.
    ///
    /// `None` for a denial, for a read-only or opaque call, and for an engine that
    /// does not size value.
    pub value_effects: Option<crate::policy::v1::ValueEffects>,
    /// Whether the decision deferred the account-dependent criteria.
    ///
    /// A provisional decision never authorizes signing: the caller first
    /// evaluates strictly with a live account read.
    pub provisional: bool,
    /// The zero-based position, in document order, of the rule that decided the
    /// call.
    ///
    /// The position counts every rule in the resolved scope, including rules
    /// whose tool pattern does not match this call, so it names the same rule for
    /// every tool. `None` for the default deny and for an engine without rules.
    pub rule_ordinal: Option<usize>,
}

/// The engine of a profile with `engine = "noop"`: it holds no rules.
///
/// | Profile | Tool | Result |
/// |---------|------|--------|
/// | standard | any | `Ok(Decision::Allow)` |
/// | protected | `destructive_hint = false` | `Ok(Decision::Allow)` |
/// | protected | `destructive_hint = true` | `Err(PolicyError::NotImplemented)` |
///
/// Some signing tools declare `destructive_hint = false`. On a protected
/// profile, the MCP server refuses them itself, because its write evidence
/// needs the V1 engine.
///
/// # Examples
///
/// ```
/// # #[serial_test::serial]
/// # fn main() {
/// # let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
/// # let _storage_home = stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
/// use stellar_agent_core::policy::{
///     Decision, McpToolRegistration, NoopPolicyEngine, PolicyEngine, ToolDescriptor,
///     ToolValueKind,
/// };
/// use stellar_agent_core::profile::schema::Profile;
///
/// let args = serde_json::Value::Null;
/// let pay = ToolDescriptor::from_registration(&McpToolRegistration {
///     name: "stellar_pay_commit",
///     destructive_hint: true,
///     read_only_hint: false,
///     chain_id_required: true,
///     value_kind: ToolValueKind::MovesValue,
/// });
/// let evaluate = |profile: &Profile| {
///     NoopPolicyEngine.evaluate(&pay, &args, profile, None, None, None, None, None, 0)
/// };
///
/// let testnet = Profile::builder_testnet("svc", "acct", "n-svc", "n-acct")
///     .with_noop_engine()
///     .build();
/// assert_eq!(evaluate(&testnet).unwrap(), Decision::Allow);
///
/// let mainnet = Profile::builder_mainnet("https://rpc.example", "svc", "acct", "n-svc", "n-acct")
///     .with_noop_engine()
///     .build();
/// assert!(evaluate(&mainnet).is_err());
/// # }
/// ```
pub struct NoopPolicyEngine;

// The sizing methods below cannot fail. They certify `NoApplicableLimit` without
// entries, because this engine holds no window state.
impl PolicyEngine for NoopPolicyEngine {
    fn opaque_signing_opted_in(&self, _tool: &ToolDescriptor) -> bool {
        true
    }

    fn record_confirmed_checked(
        &self,
        _tool: &ToolDescriptor,
        _profile: &Profile,
        _value: &v1::ValueClass,
    ) -> Result<v1::SizingOutcome, PolicyError> {
        Ok(v1::SizingOutcome::Sized(v1::CheckedSizing::new(
            v1::SizingBasis::NoApplicableLimit,
            Vec::new(),
        )?))
    }

    fn size_unvalued_call(
        &self,
        _tool: &ToolDescriptor,
        _profile: &Profile,
        _reason: v1::OpaqueReason,
        _now_ms: u64,
    ) -> Result<v1::SizingOutcome, PolicyError> {
        Ok(v1::SizingOutcome::Sized(v1::CheckedSizing::new(
            v1::SizingBasis::NoApplicableLimit,
            Vec::new(),
        )?))
    }

    fn size_no_value(
        &self,
        _tool: &ToolDescriptor,
        _profile: &Profile,
        _now_ms: u64,
    ) -> Result<v1::CheckedSizing, PolicyError> {
        v1::CheckedSizing::new(v1::SizingBasis::NoApplicableLimit, Vec::new())
    }

    fn evaluate(
        &self,
        tool: &ToolDescriptor,
        _args: &serde_json::Value,
        profile: &Profile,
        _account_view: Option<&dyn crate::policy::v1::AccountReservesView>,
        _identity_view: Option<&dyn crate::policy::v1::AccountIdentityView>,
        _counterparty_cache: Option<&dyn crate::policy::v1::CounterpartyCacheView>,
        _sep10_sessions: Option<&dyn crate::policy::v1::Sep10SessionView>,
        _sep45_sessions: Option<&dyn crate::policy::v1::Sep45SessionView>,
        _now_ms: u64,
    ) -> Result<Decision, PolicyError> {
        if !(tool.destructive_hint && profile.protection_requirements().is_protected()) {
            return Ok(Decision::Allow);
        }
        Err(PolicyError::NotImplemented {
            chain: profile.chain_id,
        })
    }
}

#[cfg(test)]
mod tests {
    #![allow(
        clippy::unwrap_used,
        clippy::expect_used,
        reason = "test-only; panics acceptable in unit tests"
    )]

    use super::*;
    use proptest::prelude::*;
    use std::collections::HashSet;

    fn testnet_profile() -> Profile {
        Profile::builder_testnet("svc", "acct", "n-svc", "n-acct")
            .with_noop_engine()
            .build()
    }

    fn protected_testnet_profile() -> Profile {
        let mut profile = testnet_profile();
        profile.protections =
            Some(crate::profile::protections::ProtectionSetting::MainnetEquivalent);
        profile
    }

    fn mainnet_profile() -> Profile {
        Profile::builder_mainnet(
            "https://rpc.example.invalid",
            "svc",
            "acct",
            "n-svc",
            "n-acct",
        )
        .with_noop_engine()
        .build()
    }

    fn destructive_tool() -> ToolDescriptor {
        ToolDescriptor::from_registration(&McpToolRegistration {
            name: "stellar_pay",
            destructive_hint: true,
            read_only_hint: false,
            chain_id_required: false,
            value_kind: crate::policy::ToolValueKind::ReadOnly,
        })
    }

    fn read_tool() -> ToolDescriptor {
        ToolDescriptor::from_registration(&McpToolRegistration {
            name: "stellar_balances",
            destructive_hint: false,
            read_only_hint: false,
            chain_id_required: false,
            value_kind: crate::policy::ToolValueKind::ReadOnly,
        })
    }

    #[test]
    #[serial_test::serial]
    fn testnet_destructive_tool_allowed() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let engine = NoopPolicyEngine;
        let result = engine.evaluate(
            &destructive_tool(),
            &serde_json::Value::Null,
            &testnet_profile(),
            None,
            None,
            None,
            None,
            None,
            1_700_000_000_000,
        );
        assert_eq!(result.unwrap(), Decision::Allow);
    }

    #[test]
    #[serial_test::serial]
    fn testnet_read_tool_allowed() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let engine = NoopPolicyEngine;
        let result = engine.evaluate(
            &read_tool(),
            &serde_json::Value::Null,
            &testnet_profile(),
            None,
            None,
            None,
            None,
            None,
            1_700_000_000_000,
        );
        assert_eq!(result.unwrap(), Decision::Allow);
    }

    #[test]
    #[serial_test::serial]
    fn protected_read_tool_allowed() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let engine = NoopPolicyEngine;
        for profile in [mainnet_profile(), protected_testnet_profile()] {
            let result = engine.evaluate(
                &read_tool(),
                &serde_json::Value::Null,
                &profile,
                None,
                None,
                None,
                None,
                None,
                1_700_000_000_000,
            );
            assert_eq!(result.unwrap(), Decision::Allow, "{}", profile.chain_id);
        }
    }

    #[test]
    #[serial_test::serial]
    fn protected_destructive_tool_not_implemented() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let engine = NoopPolicyEngine;
        for (profile, expected) in [
            (
                mainnet_profile(),
                "policy engine not implemented for mainnet destructive tools; configure a full \
                 policy engine to enable mainnet writes (policy.engine_required)",
            ),
            (
                protected_testnet_profile(),
                "policy engine not implemented for destructive tools on a protected profile; \
                 configure a full policy engine (policy.engine_required)",
            ),
        ] {
            let result = engine.evaluate(
                &destructive_tool(),
                &serde_json::Value::Null,
                &profile,
                None,
                None,
                None,
                None,
                None,
                1_700_000_000_000,
            );
            let error = result.unwrap_err();
            assert_eq!(error.to_string(), expected);
            assert_eq!(error.wire_code(), "policy.engine_required");
        }
    }

    #[test]
    fn noop_engine_is_send_sync() {
        fn assert_send_sync<T: Send + Sync>() {}
        assert_send_sync::<NoopPolicyEngine>();
    }

    /// The message names both causes, and its command quotes the profile name.
    #[test]
    fn owner_signature_invalid_message_names_both_causes_and_the_signing_command() {
        let error = PolicyError::OwnerSignatureInvalid {
            profile: stellar_agent_test_support::command_text::NAME_TO_QUOTE.to_owned(),
        };
        assert_eq!(
            error.to_string(),
            "the policy file of profile it's mine does not match its owner signature: it \
             changed after it was signed, or the signature is not from the enrolled owner key; \
             the owner reads the file, corrects what does not belong there, and signs it again \
             with `stellar-agent profile sign-policy --profile 'it'\"'\"'s mine' \
             --secret-env OWNER_KEY`"
        );
    }

    /// Rules file errors explain what happened and how to proceed.
    #[test]
    fn accepted_file_errors_say_what_happened_and_what_to_do() {
        for (error, text) in [
            (
                PolicyError::ProtectionsUnbound,
                stellar_agent_test_support::rejected_value::PROTECTIONS_UNBOUND,
            ),
            (
                PolicyError::SequenceRollback,
                "policy.sequence_rollback: this rules file is older than the last one that this \
                 wallet accepted, or it is a version 1 file without a sequence number. Put the \
                 newest signed file back. If it is lost, check every limit and recipient in this \
                 file, then sign it as version 2",
            ),
            (
                PolicyError::SequenceFork,
                "policy.sequence_fork: this rules file has the same sequence number as the last \
                 one that this wallet accepted, but other content or another owner. Put the \
                 accepted file back, or check this one and sign it again",
            ),
            (
                PolicyError::PinAbsent,
                "policy.pin_absent: the wallet has no usable record of the rules file that it \
                 accepted last, although this profile has used signed rules before. The record or \
                 its lock file was lost. For a protected profile, \"stellar-agent profile \
                 enable-protections --profile NAME --check\" says which one and what to do",
            ),
            (
                PolicyError::OwnerRotationRequired,
                "policy.owner_rotation_required: another owner key signed this rules file, and it \
                 holds no confirmation by the previous owner. \"stellar-agent profile \
                 enroll-owner-key --help\" describes how to change the owner",
            ),
            (
                PolicyError::OwnerRotationInvalid,
                "policy.owner_rotation_invalid: the confirmation by the previous owner does not \
                 verify for this rules file and this owner key. \"stellar-agent profile \
                 enroll-owner-key --help\" describes how to change the owner",
            ),
        ] {
            assert_eq!(error.to_string(), text);
        }
    }

    fn representative_policy_errors(detail: &str, profile: &str) -> Vec<PolicyError> {
        // Variant-change reminder: fails to compile when a PolicyError variant
        // is added or removed so the fixture vector below can be updated in
        // lockstep. The vector itself is maintained independently.
        fn _exhaustiveness_guard(e: &PolicyError) {
            match e {
                PolicyError::EngineSelectionUnsigned { .. } => {}
                PolicyError::ResetConsentReplayed => {}
                PolicyError::ProtectionsTableOnStandard => {}
                PolicyError::ProtectionsChainMismatch { .. } => {}
                PolicyError::SequenceRollback => {}
                PolicyError::PinAbsent => {}
                PolicyError::OwnerRotationRequired => {}
                PolicyError::OwnerRotationInvalid => {}
                PolicyError::SequenceFork => {}
                PolicyError::StateLockBusy => {}
                PolicyError::StateLockIo { .. } => {}
                PolicyError::ProtectedMinimumUnmet { .. } => {}
                PolicyError::PinUnusable { .. } => {}
                PolicyError::TestOwnerKeyRefused => {}
                PolicyError::NotImplemented { .. } => {}
                PolicyError::PolicyFileLoadFailed { .. } => {}
                PolicyError::PolicyFileParseFailed { .. } => {}
                PolicyError::ProtectionsUnbound => {}
                PolicyError::OwnerSignatureInvalid { .. } => {}
                PolicyError::MissingOwnerKey { .. } => {}
                PolicyError::ScopeResolutionFailed { .. } => {}
                PolicyError::CriterionEvaluationFailed { .. } => {}
                PolicyError::AccountingOverflow => {}
                PolicyError::AccountingInvalid => {}
                PolicyError::Internal { .. } => {}
            }
        }

        vec![
            PolicyError::ProtectionsTableOnStandard,
            PolicyError::ProtectionsChainMismatch {
                expected: "stellar:mainnet",
            },
            PolicyError::EngineSelectionUnsigned { selection: "noop" },
            PolicyError::ResetConsentReplayed,
            PolicyError::SequenceRollback,
            PolicyError::PinAbsent,
            PolicyError::OwnerRotationRequired,
            PolicyError::OwnerRotationInvalid,
            PolicyError::SequenceFork,
            PolicyError::StateLockBusy,
            PolicyError::StateLockIo {
                kind: std::io::ErrorKind::PermissionDenied,
            },
            PolicyError::ProtectedMinimumUnmet {
                requirement: "scope",
                rule: None,
            },
            PolicyError::PinUnusable {
                detail: detail.to_owned(),
            },
            PolicyError::TestOwnerKeyRefused,
            PolicyError::NotImplemented {
                chain: crate::profile::caip2::Caip2::Testnet,
            },
            PolicyError::PolicyFileLoadFailed {
                detail: detail.to_owned(),
            },
            PolicyError::ProtectionsUnbound,
            PolicyError::PolicyFileParseFailed {
                detail: detail.to_owned(),
            },
            PolicyError::OwnerSignatureInvalid {
                profile: profile.to_owned(),
            },
            PolicyError::MissingOwnerKey {
                profile: profile.to_owned(),
            },
            PolicyError::ScopeResolutionFailed {
                detail: detail.to_owned(),
            },
            PolicyError::CriterionEvaluationFailed {
                detail: detail.to_owned(),
            },
            PolicyError::AccountingOverflow,
            PolicyError::AccountingInvalid,
            PolicyError::Internal {
                detail: detail.to_owned(),
            },
        ]
    }

    fn expected_policy_error_wire_code(err: &PolicyError) -> &'static str {
        match err {
            PolicyError::EngineSelectionUnsigned { .. } => "policy.engine_selection_unsigned",
            PolicyError::ResetConsentReplayed => "policy.reset_consent_replayed",
            PolicyError::ProtectionsTableOnStandard => "policy.protections_table_on_standard",
            PolicyError::ProtectionsChainMismatch { .. } => "policy.protections_chain_mismatch",
            PolicyError::SequenceRollback => "policy.sequence_rollback",
            PolicyError::PinAbsent => "policy.pin_absent",
            PolicyError::OwnerRotationRequired => "policy.owner_rotation_required",
            PolicyError::OwnerRotationInvalid => "policy.owner_rotation_invalid",
            PolicyError::SequenceFork => "policy.sequence_fork",
            PolicyError::StateLockBusy => "policy.state_lock_busy",
            PolicyError::StateLockIo { .. } => "policy.state_lock_io",
            PolicyError::ProtectedMinimumUnmet { .. } => "policy.protected_minimum_unmet",
            PolicyError::PinUnusable { .. } => "policy.pin_unusable",
            PolicyError::TestOwnerKeyRefused => "policy.engine_unavailable",
            PolicyError::NotImplemented { .. } => "policy.engine_required",
            PolicyError::PolicyFileLoadFailed { .. } => "policy.policy_file_load_failed",
            PolicyError::PolicyFileParseFailed { .. } => "policy.policy_file_parse_failed",
            PolicyError::ProtectionsUnbound => "policy.protections_unbound",
            PolicyError::OwnerSignatureInvalid { .. } => "policy.owner_signature_invalid",
            PolicyError::MissingOwnerKey { .. } => "policy.missing_owner_key",
            PolicyError::ScopeResolutionFailed { .. } => "policy.scope_resolution_failed",
            PolicyError::CriterionEvaluationFailed { .. } => "policy.criterion_evaluation_failed",
            PolicyError::AccountingOverflow => "policy.accounting_overflow",
            PolicyError::AccountingInvalid => "policy.accounting_invalid",
            PolicyError::Internal { .. } => "policy.internal",
        }
    }

    fn is_policy_wire_code(code: &str) -> bool {
        let Some(suffix) = code.strip_prefix("policy.") else {
            return false;
        };
        !suffix.is_empty()
            && suffix
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'.')
    }

    #[test]
    fn policy_error_wire_codes_are_unique_and_stable() {
        let errors = representative_policy_errors("detail", "profile");
        let mut seen = HashSet::new();

        for err in &errors {
            let code = err.wire_code();
            assert_eq!(code, expected_policy_error_wire_code(err));
            assert!(is_policy_wire_code(code), "invalid wire code: {code}");
            assert!(seen.insert(code), "duplicate wire code: {code}");
        }

        assert_eq!(
            seen.len(),
            representative_policy_errors("d", "p").len(),
            "wire codes must be unique across all variants"
        );
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(10_000))]

        #[test]
        fn policy_error_wire_codes_do_not_depend_on_payload(
            detail in "[a-z0-9_./:-]{0,64}",
            profile in "[a-z0-9_./:-]{0,64}",
        ) {
            for err in representative_policy_errors(&detail, &profile) {
                prop_assert_eq!(err.wire_code(), expected_policy_error_wire_code(&err));
                prop_assert!(is_policy_wire_code(err.wire_code()));
            }
        }
    }

    // ── i128 stroop-field wire encoding (decimal string, no clamp) ───────────

    /// `PerTxCapExceeded`'s stroop fields carry a value strictly greater than
    /// `i64::MAX` (an i128 token quantity) and must serialize as decimal
    /// STRINGS, not JSON numbers: a JSON number cannot carry this precision
    /// losslessly across a JS/TS MCP client. Asserts the exact full i128
    /// decimal, not merely "is a string".
    #[test]
    fn deny_reason_per_tx_cap_exceeded_i128_beyond_i64_max_serializes_as_decimal_string() {
        let max_stroops: i128 = i128::from(i64::MAX) + 1;
        let attempted_stroops: i128 = i128::from(i64::MAX) + 2;
        let r = DenyReason::PerTxCapExceeded {
            asset: "native".into(),
            max_stroops,
            attempted_stroops,
        };
        let json = serde_json::to_value(&r).unwrap();
        assert_eq!(
            json["PerTxCapExceeded"]["max_stroops"],
            max_stroops.to_string(),
            "max_stroops beyond i64::MAX must serialize as its full i128 decimal string"
        );
        assert_eq!(
            json["PerTxCapExceeded"]["attempted_stroops"],
            attempted_stroops.to_string(),
            "attempted_stroops beyond i64::MAX must serialize as its full i128 decimal string"
        );
        assert!(
            json["PerTxCapExceeded"]["max_stroops"].is_string()
                && json["PerTxCapExceeded"]["attempted_stroops"].is_string(),
            "both stroop fields must be JSON strings, not numbers: {json}"
        );
    }

    /// Same assertion for `PerPeriodCapExceeded`'s three stroop fields.
    #[test]
    fn deny_reason_per_period_cap_exceeded_i128_beyond_i64_max_serializes_as_decimal_string() {
        let max_stroops: i128 = i128::from(i64::MAX) + 1;
        let attempted_stroops: i128 = i128::from(i64::MAX) + 2;
        let period_used_stroops: i128 = i128::from(i64::MAX) + 3;
        let r = DenyReason::PerPeriodCapExceeded {
            asset: "native".into(),
            window: "1d".into(),
            max_stroops,
            attempted_stroops,
            period_used_stroops,
        };
        let json = serde_json::to_value(&r).unwrap();
        let payload = &json["PerPeriodCapExceeded"];
        assert_eq!(payload["max_stroops"], max_stroops.to_string());
        assert_eq!(payload["attempted_stroops"], attempted_stroops.to_string());
        assert_eq!(
            payload["period_used_stroops"],
            period_used_stroops.to_string()
        );
        assert!(
            payload["max_stroops"].is_string()
                && payload["attempted_stroops"].is_string()
                && payload["period_used_stroops"].is_string(),
            "all three stroop fields must be JSON strings, not numbers: {json}"
        );
    }

    /// Same assertion for `MinimumReserveBreached`'s two stroop fields.
    #[test]
    fn deny_reason_minimum_reserve_breached_i128_beyond_i64_max_serializes_as_decimal_string() {
        let reserve_required_stroops: i128 = i128::from(i64::MAX) + 1;
        let balance_stroops: i128 = i128::from(i64::MAX) + 2;
        let r = DenyReason::MinimumReserveBreached {
            reserve_required_stroops,
            balance_stroops,
        };
        let json = serde_json::to_value(&r).unwrap();
        let payload = &json["MinimumReserveBreached"];
        assert_eq!(
            payload["reserve_required_stroops"],
            reserve_required_stroops.to_string()
        );
        assert_eq!(payload["balance_stroops"], balance_stroops.to_string());
        assert!(
            payload["reserve_required_stroops"].is_string()
                && payload["balance_stroops"].is_string(),
            "both stroop fields must be JSON strings, not numbers: {json}"
        );
    }

    /// `#[serde(with = "crate::wire_stroops::i128")]` round-trips exactly (no
    /// clamp) through the underlying encoder used by `DenyReason` i128 stroop
    /// fields, verified directly against the encoder
    /// (`DenyReason` itself is `Serialize`-only; the encoder's own
    /// `Deserialize` half is exercised here, matching the exact `with =`
    /// path each field above uses).
    #[test]
    fn wire_stroops_i128_round_trips_value_beyond_i64_max_with_no_clamp() {
        #[derive(serde::Serialize, serde::Deserialize)]
        struct Wrapper {
            #[serde(with = "crate::wire_stroops::i128")]
            v: i128,
        }
        let v: i128 = i128::from(i64::MAX) + 12_345;
        let w = Wrapper { v };
        let json = serde_json::to_value(&w).unwrap();
        assert_eq!(json["v"], v.to_string());
        let round_tripped: Wrapper = serde_json::from_value(json).unwrap();
        assert_eq!(
            round_tripped.v, v,
            "an i128 value beyond i64::MAX must round-trip exactly, with no saturating clamp"
        );
    }

    #[test]
    fn unlisted_bound_labels_are_stable() {
        assert_eq!(UnlistedBound::PerTx.as_str(), "per_tx");
        assert_eq!(
            serde_json::to_string(&UnlistedBound::PerPeriod).unwrap(),
            r#""per_period""#
        );
    }

    #[test]
    fn tool_value_kind_defaults_to_read_only() {
        assert_eq!(ToolValueKind::default(), ToolValueKind::ReadOnly);
    }

    /// An account address, for the words of a denial or an approval.
    pub(super) const ACCOUNT: &str = "GA5ZSEJYB37JRC5AVCIA5MOP4RHTM335X2KGX3IHOJAPP5RE34K4KZVN";

    /// A contract address, for the words of a denial or an approval.
    pub(super) const CONTRACT: &str = "CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAD2KM";

    /// One value of each `DenyReason` variant, the closed inventory that the
    /// tests of its codes and its words share.
    pub(super) fn every_deny_reason() -> Vec<DenyReason> {
        let native = || "native".to_owned();
        let reasons = vec![
            DenyReason::AssetNotAllowlisted,
            DenyReason::PerTxCapExceeded {
                asset: native(),
                max_stroops: 1_000_000_000,
                attempted_stroops: 1_500_000_000,
            },
            DenyReason::PerTxCapOverflow {
                asset: native(),
                max_stroops: 1_000_000_000,
            },
            DenyReason::ApprovalAboveExceeded {
                asset: native(),
                max_stroops: 100_000_000,
                attempted_stroops: 200_000_000,
            },
            DenyReason::ApprovalAboveOverflow {
                asset: native(),
                max_stroops: 100_000_000,
            },
            DenyReason::PerPeriodCapExceeded {
                asset: native(),
                window: "1d".into(),
                max_stroops: 2_000_000_000,
                attempted_stroops: 710_000_000,
                period_used_stroops: 1_300_000_000,
            },
            DenyReason::PerPeriodCapOverflow {
                asset: native(),
                window: "1d".into(),
                max_stroops: 2_000_000_000,
            },
            DenyReason::UnlistedBudgetExceeded {
                asset: native(),
                bound: UnlistedBound::PerTx,
                max_stroops: 500_000_000,
                attempted_stroops: 710_000_000,
            },
            DenyReason::UnlistedBudgetOverflow {
                asset: native(),
                bound: UnlistedBound::PerTx,
                max_stroops: 500_000_000,
            },
            DenyReason::TotalBudgetExhausted {
                asset: native(),
                max_stroops: 5_000_000_000,
                remaining_stroops: 200_000_000,
            },
            DenyReason::RateLimitExceeded {
                window: "1h".into(),
                max_calls: 5,
                calls_in_window: 5,
            },
            DenyReason::CounterpartyDenied {
                kind: "G_ACCOUNT".into(),
                value: ACCOUNT.into(),
            },
            DenyReason::CounterpartyKindUnsupported {
                kind: "SEP10_IDENTITY".into(),
            },
            DenyReason::MemoBindingMismatch {
                kind: "text".into(),
            },
            DenyReason::MinimumReserveBreached {
                reserve_required_stroops: 35_000_000,
                balance_stroops: 100_000_000,
            },
            DenyReason::AccountFloorRefused {
                min_stroops: 1_000_000_000,
                balance_after_stroops: 995_000_000,
            },
            DenyReason::AccountUnread,
            DenyReason::AccountCoveragePending {
                retry_after_seconds: 310,
            },
            DenyReason::AccountStale { age_ms: 120_001 },
            DenyReason::OwnerSignatureStale {
                rotated_at: "2026-04-29T00:00:00Z".into(),
            },
            DenyReason::NoMatchingRule,
            DenyReason::ExplicitRuleDeny,
            DenyReason::EvaluationError {
                detail: "the state is unreadable".into(),
            },
            DenyReason::UnsizableValueEffect {
                detail: "the call has no amount".into(),
            },
            DenyReason::HomeDomainNotResolved {
                home_domain: "example.com".into(),
            },
            DenyReason::Sep10SessionMissing {
                account_id: ACCOUNT.into(),
            },
            DenyReason::Sep45SessionMissing {
                contract_id: CONTRACT.into(),
            },
            DenyReason::InnerInvocationCountCapExceeded {
                max: 3,
                attempted: 5,
            },
            DenyReason::BundleAggregateCapExceeded {
                asset: Some(native()),
                max: 1_000_000_000,
                sum: 1_500_000_000,
            },
            DenyReason::BundleContainsGenericKind { inner_index: 2 },
            DenyReason::BundleDenied {
                inner_index: 2,
                deny_reason: Box::new(DenyReason::NoMatchingRule),
            },
            DenyReason::QuorumNotSatisfied {
                groups_short_by: vec!["a".into(), "b".into()],
                combinator: "And".into(),
            },
        ];
        assert_eq!(
            reasons
                .iter()
                .map(std::mem::discriminant)
                .collect::<std::collections::HashSet<_>>()
                .len(),
            32,
            "the inventory must name every DenyReason variant"
        );
        reasons
    }

    /// Every policy `DenyReason` variant's full wire code is its `code()`
    /// under the `policy.deny.` prefix, and every account variant's wire code
    /// is its `code()` unprefixed, so a surface that reports a denial through a
    /// typed error names it exactly as the gate does.
    #[test]
    fn deny_reason_wire_codes_match_variant_namespaces() {
        for reason in every_deny_reason() {
            let expected = if matches!(
                reason,
                DenyReason::AccountFloorRefused { .. }
                    | DenyReason::AccountUnread
                    | DenyReason::AccountCoveragePending { .. }
                    | DenyReason::AccountStale { .. }
            ) {
                assert!(reason.code().starts_with("account."), "{reason:?}");
                reason.code().to_owned()
            } else {
                format!("policy.deny.{}", reason.code())
            };
            assert_eq!(reason.wire_code(), expected, "{reason:?}");
        }
    }

    // ── Decision variants ─────────────────────────────────────────────────────

    #[test]
    fn decision_deny_wraps_deny_reason() {
        let d = Decision::Deny(DenyReason::NoMatchingRule);
        assert!(matches!(d, Decision::Deny(DenyReason::NoMatchingRule)));
    }

    #[test]
    fn decision_require_approval_roundtrip() {
        let req = ApprovalRequest::new("nonce-abc".into(), 120);
        let d = Decision::RequireApproval(req.clone());
        assert!(matches!(d, Decision::RequireApproval(_)));
        if let Decision::RequireApproval(inner) = d {
            assert_eq!(inner, req);
        }
    }

    #[test]
    fn approval_request_accepts_loopback_approve_url() {
        let req = ApprovalRequest::new("nonce-abc".into(), 120)
            .with_approval_url("http://127.0.0.1:54321/approve/abc".into())
            .unwrap();

        assert_eq!(
            req.approval_url.as_deref(),
            Some("http://127.0.0.1:54321/approve/abc")
        );
    }

    #[test]
    fn approval_request_accepts_localhost_register_url() {
        let req = ApprovalRequest::new("nonce-abc".into(), 120)
            .with_approval_url("http://localhost:1234/register/xyz".into())
            .unwrap();

        assert_eq!(
            req.approval_url.as_deref(),
            Some("http://localhost:1234/register/xyz")
        );
    }

    #[test]
    fn approval_request_rejects_https_url() {
        let err = ApprovalRequest::new("nonce-abc".into(), 120)
            .with_approval_url("https://127.0.0.1:54321/approve/abc".into())
            .unwrap_err();

        assert!(matches!(err, ApprovalError::Invalid { .. }));
    }

    #[test]
    fn approval_request_rejects_external_host() {
        let err = ApprovalRequest::new("nonce-abc".into(), 120)
            .with_approval_url("http://example.com:54321/approve/abc".into())
            .unwrap_err();

        assert!(matches!(err, ApprovalError::Invalid { .. }));
    }

    #[test]
    fn approval_request_rejects_url_without_port() {
        let err = ApprovalRequest::new("nonce-abc".into(), 120)
            .with_approval_url("http://127.0.0.1/approve/abc".into())
            .unwrap_err();

        assert!(matches!(err, ApprovalError::Invalid { .. }));
    }

    #[test]
    fn approval_request_rejects_path_outside_allowlist() {
        let err = ApprovalRequest::new("nonce-abc".into(), 120)
            .with_approval_url("http://127.0.0.1:54321/other/abc".into())
            .unwrap_err();

        assert!(matches!(err, ApprovalError::Invalid { .. }));
    }

    #[test]
    fn approval_request_rejects_non_http_scheme() {
        let err = ApprovalRequest::new("nonce-abc".into(), 120)
            .with_approval_url("ws://127.0.0.1:54321/approve/abc".into())
            .unwrap_err();

        assert!(matches!(err, ApprovalError::Invalid { .. }));
    }
}
