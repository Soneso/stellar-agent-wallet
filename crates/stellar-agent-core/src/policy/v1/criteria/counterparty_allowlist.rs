//! Counterparty allowlist criterion.
//!
//! `CounterpartyAllowlistCriterion` checks that the destination account or
//! asset issuer in the current tool call appears on a configured allowlist.
//!
//! # Supported kinds
//!
//! - `G_ACCOUNT`: G or M destination address.
//! - `C_ACCOUNT`: C or W destination address.
//! - `KNOWN_ISSUER` — asset issuer G-strkey for non-native payments.
//! - `HOME_DOMAIN` — the `home_domain` field of the destination's on-chain
//!   `AccountEntry`, resolved via `AccountIdentityView::home_domain`.
//!
//! Unsupported kinds (`SEP10_IDENTITY`, `ONE_TIME_ADDRESS`) return
//! [`DenyReason::CounterpartyKindUnsupported`] rather than silently allowing;
//! these kinds are reserved for future wiring.
//!
//! # TOML shape
//!
//! ```toml
//! { kind = "counterparty_allowlist", kinds = ["G_ACCOUNT"], allowlist = ["GABC...", "GXYZ..."] }
//! { kind = "counterparty_allowlist", kinds = ["KNOWN_ISSUER"], allowlist = ["USDC:GA5Z..."] }
//! { kind = "counterparty_allowlist", kinds = ["KNOWN_ISSUER"], allowlist = ["USDC:GA5Z..."], gate_inflows = true }
//! { kind = "counterparty_allowlist", kinds = ["HOME_DOMAIN"], allowlist = ["circle.com", "stellar.org"] }
//! ```
//!
//! `kinds` selects address alternatives and other required checks.
//! `allowlist` is the approved set for all listed kinds. `gate_inflows` (bool, default
//! `false`) is a `KNOWN_ISSUER`-only opt-in — see the KNOWN_ISSUER section
//! below.
//!
//! # Address kinds
//!
//! G and C kinds are alternatives in one address check. A destination is
//! listed only when its kind is selected and its exact string or base address
//! occurs in the list. M uses G_ACCOUNT and its G base; W uses C_ACCOUNT
//! and its C base. Entries compare byte for byte. An exact M or W entry
//! covers only that mux id. Payment-envelope decoding supplies the full M.
//! The check runs at the first address kind; duplicates add no check.
//! Issuer and domain checks remain required before the unlisted mode applies.
//! With no address kind, no address check runs.
//!
//! Missing destinations are unverifiable. Other strkey forms and malformed
//! strings return an evaluation error without the input or decoder detail.
//! Raw arguments receive a denial for an unlisted address in every mode.
//! The opaque own-rule check of SEP-43 signing, undecodable staged pay or claim
//! envelopes, and generic bundle inners refuse even under `allow_opaque_signing`.
//! That check has no evaluated effects: no recipient class or amount exists for
//! a budget or approval threshold to bind. Each decoded SEP-43 payment then
//! reaches its payment tool's rule with evaluated effects.
//! A budget refuses generic bundle inners before evaluating any inner.
//!
//! # KNOWN_ISSUER logic
//!
//! Extracts `args["asset"]`; for non-native assets (`"CODE:G…issuer"`) the
//! issuer G-strkey is matched against the allowlist entries of the form
//! `"CODE:Gissuer"`.  A native-asset payment passes through (no issuer to
//! check).
//!
//! ## Debit-only scoping (default) and the `gate_inflows` opt-in
//!
//! By default `KNOWN_ISSUER` checks only DEBIT legs (an outflow leaving the
//! wallet) — an inflow leg (e.g. a vault withdraw or a DEX trade's receive
//! withdrawal, [`ActionKind::carries_debit`](crate::policy::v1::value::ActionKind::carries_debit)
//! `== false`) is never scrutinised, so tokens received from an
//! un-allowlisted issuer are not gated. Setting the criterion's `gate_inflows`
//! flag to `true` (TOML: `gate_inflows = true`; default `false`, so existing
//! policy files parse unchanged and existing rules keep today's debit-only
//! behavior) extends `KNOWN_ISSUER` to evaluate EVERY leg of the descriptor,
//! debit and inflow alike: an inflow leg whose asset issuer is not
//! allowlisted denies with the same [`DenyReason::CounterpartyDenied`] shape,
//! with an inflow-specific `value` detail so an operator can distinguish an
//! inflow denial from a debit denial in triage. An inflow leg whose asset is
//! `None` (unresolved — e.g. a share-denominated withdrawal with no
//! resolvable underlying asset) denies fail-closed when `gate_inflows` is
//! `true`, the same posture as the existing asset-`None` debit handling.
//! `gate_inflows` affects `KNOWN_ISSUER` only; the other counterparty kinds
//! (`G_ACCOUNT` / `C_ACCOUNT` / `HOME_DOMAIN`) keep their existing leg
//! scoping regardless of this flag.
//!
//! # HOME_DOMAIN logic — trust model
//!
//! `home_domain` on `AccountEntry` is a **self-asserted** field: any account
//! can set it to an allowlisted string via `SetOptions` at zero cost. Matching
//! the self-assertion alone (the behavior for the other kinds) lets an attacker-controlled
//! account impersonate an allowlisted operator simply by copying that
//! operator's `home_domain` string onto its own `AccountEntry` — the homoglyph
//! defence below bounds which BYTES the string may contain, not whether the
//! assertion is true.
//!
//! `HOME_DOMAIN` therefore requires a **verified, bidirectional** binding
//! before the allowlist is even consulted:
//!
//! 1. The destination account's on-chain `home_domain` resolves via
//!    [`crate::policy::v1::AccountIdentityView::home_domain`] (self-asserted;
//!    the same shape as every other kind's deny).
//! 2. Strict-ASCII homoglyph defence on the resolved value (unchanged).
//! 3. **Domain verification**: [`EvalContext::counterparty_cache`] must be
//!    populated AND report a live binding for the domain
//!    ([`crate::policy::v1::CounterpartyCacheView::has_resolved`]) — proof the
//!    wallet operator has independently fetched a real `stellar.toml` at that
//!    domain (via `stellar-agent counterparty warm-up` or
//!    `stellar-agent counterparty refresh <domain>`), not merely that the
//!    on-chain field contains a plausible-looking string.
//! 4. **Account-listing verification**: the resolved domain's cached
//!    `stellar.toml` `ACCOUNTS` list must name THIS account
//!    ([`crate::policy::v1::CounterpartyCacheView::is_account_listed`]) — the
//!    bidirectional half of the proof.  Without it, step 3 alone would still
//!    let any account that copies an ALREADY-cached, legitimate operator's
//!    `home_domain` string pass, since `has_resolved` is keyed by domain only.
//! 5. Only once steps 3–4 both pass does the resolved domain get checked
//!    against the operator's `allowlist` — a verified-but-non-allowlisted
//!    domain still denies, distinctly from an unverified one (see the `value`
//!    field on each deny below).
//!
//! # Cache freshness
//!
//! `HOME_DOMAIN` rules require a live entry that lists the counterparty account.
//! A binding is evidence for one hour from its fetch. Operators run
//! `stellar-agent counterparty warm-up` on a schedule shorter than one hour.
//! Warm-up refreshes domain candidates from criteria containing `HOME_DOMAIN`,
//! skipping Stellar strkeys and `CODE:ISSUER` values. The command
//! `stellar-agent counterparty refresh <domain>` refreshes one domain.
//! Warm-up covers only `counterparty_allowlist` criteria, so a policy that uses
//! the `home_domain_resolved` criterion keeps each domain it relies on live
//! with a scheduled `stellar-agent counterparty refresh <domain>`.
//!
//! # Deny detail
//!
//! All `HOME_DOMAIN` denials use [`DenyReason::CounterpartyDenied`] with
//! `kind = "HOME_DOMAIN"`; the `value` field text distinguishes the failure
//! mode for operator triage: no on-chain domain, non-ASCII homoglyph, cache
//! not populated, no live domain binding in the cache, account not listed by the
//! domain's `stellar.toml`, or (only once verified) not on the allowlist.
//!
//! # Unlisted recipients
//!
//! A version 2 policy can give one criterion per rule an `unlisted` table,
//! and every table of the policy equals the first. Equal budget tables share
//! one counter per asset across the rules that carry them. A rule without a
//! table, its allow list, and its caps are unaffected. A table decides a call
//! whose only failure is a debit recipient that is well-formed, verified, and
//! outside this criterion's own list ([`RecipientClass::Unlisted`]):
//!
//! ```toml
//! { kind = "counterparty_allowlist", kinds = ["G_ACCOUNT"], allowlist = ["GABC..."], unlisted = { mode = "approval" } }
//! { kind = "counterparty_allowlist", kinds = ["G_ACCOUNT"], allowlist = ["GABC..."], unlisted = { mode = "budget", per_tx_stroops = 2000000, per_period_stroops = 5000000, asset = "native", window = "1d" } }
//! ```
//!
//! - `deny`, the default, returns the criterion's denial.
//! - `approval` requires approval at any amount.
//! - `budget` admits the call when its debit in `asset` stays within
//!   `per_tx_stroops` and, with the window's earlier unlisted debits, within
//!   `per_period_stroops`. Every rule's budget in one asset and window shares
//!   the bucket `unlisted:<asset>`.
//!
//! A missing destination or asset, an unverified home domain, or an
//! unsupported kind is [`RecipientClass::Unverifiable`] and keeps the denial in
//! every mode, as do an inflow-leg denial and the raw-argument path. The
//! strictest class over the debit legs governs the call.

use stellar_strkey::{Strkey, ed25519::PublicKey};

use crate::policy::v1::EvalContext;
use crate::policy::v1::asset_equivalence::{assets_equivalent, total_budget_identity};
use crate::policy::v1::bundle::{BundleStateOverlay, InnerOpDescriptor};
use crate::policy::v1::criteria::Criterion;
use crate::policy::v1::criteria::descriptor::{BucketDescriptor, BucketKind};
use crate::policy::v1::criteria::per_period_cap::Window;
use crate::policy::v1::criteria::state_store::{
    StateKey, StateStoreError, WindowEntry, WindowLimit,
};
use crate::policy::v1::loader::DEFAULT_APPROVAL_TTL_SECONDS;
use crate::policy::v1::value::{
    ValueClass, ValueEffects, ValueGate, ValueLeg, asset_normalise, classify_value,
    value_class_for_inner,
};
use crate::policy::{ApprovalRequest, Decision, DenyReason, PolicyError, UnlistedBound};

#[cfg(test)]
thread_local! {
    /// Counts entries into `address_check` on the current test thread.
    static ADDRESS_CHECK_RUNS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

// ─────────────────────────────────────────────────────────────────────────────
// CounterpartyKind
// ─────────────────────────────────────────────────────────────────────────────

/// The dimension(s) along which a counterparty is identified.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum CounterpartyKind {
    /// A classic or muxed Stellar account address (G or M strkey).
    GAccount,
    /// A Soroban contract address (C-strkey).
    CAccount,
    /// The issuer of the asset being transferred (G-strkey).
    KnownIssuer,
    /// SEP-10 authenticated identity (reserved; not currently evaluated).
    Sep10Identity,
    /// Verified `home_domain` of the destination account.
    HomeDomain,
    /// Single-use or unverified address (reserved; not currently evaluated).
    OneTimeAddress,
}

impl CounterpartyKind {
    /// Parses a kind string from TOML.
    ///
    /// # Errors
    ///
    /// Returns [`PolicyError::PolicyFileParseFailed`] for unrecognised strings.
    ///
    /// # Examples
    ///
    /// ```
    /// use stellar_agent_core::policy::v1::criteria::counterparty_allowlist::CounterpartyKind;
    ///
    /// assert_eq!(
    ///     CounterpartyKind::parse("G_ACCOUNT").unwrap(),
    ///     CounterpartyKind::GAccount,
    /// );
    /// ```
    pub fn parse(s: &str) -> Result<Self, PolicyError> {
        match s {
            "G_ACCOUNT" => Ok(Self::GAccount),
            "C_ACCOUNT" => Ok(Self::CAccount),
            "KNOWN_ISSUER" => Ok(Self::KnownIssuer),
            "SEP10_IDENTITY" => Ok(Self::Sep10Identity),
            "HOME_DOMAIN" => Ok(Self::HomeDomain),
            "ONE_TIME_ADDRESS" => Ok(Self::OneTimeAddress),
            _ => Err(PolicyError::PolicyFileParseFailed {
                detail: "counterparty_allowlist: unknown kind; \
                     accepted: G_ACCOUNT, C_ACCOUNT, KNOWN_ISSUER, \
                     SEP10_IDENTITY, HOME_DOMAIN, ONE_TIME_ADDRESS"
                    .into(),
            }),
        }
    }

    /// Returns the TOML tag string for this kind.
    #[must_use]
    pub fn tag(&self) -> &'static str {
        match self {
            Self::GAccount => "G_ACCOUNT",
            Self::CAccount => "C_ACCOUNT",
            Self::KnownIssuer => "KNOWN_ISSUER",
            Self::Sep10Identity => "SEP10_IDENTITY",
            Self::HomeDomain => "HOME_DOMAIN",
            Self::OneTimeAddress => "ONE_TIME_ADDRESS",
        }
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// RecipientClass / UnlistedMode
// ─────────────────────────────────────────────────────────────────────────────

/// The class a counterparty criterion assigns to the recipients of a call.
///
/// Only debit legs are classified; an inflow leg has no recipient class. The
/// strictest class over the legs and kinds governs the call:
/// `Unverifiable`, then `Unlisted`, then `Listed`. Address alternatives
/// contribute one class. Reserved kinds are unverifiable even without debits.
///
/// # Examples
///
/// ```
/// use stellar_agent_core::policy::v1::criteria::counterparty_allowlist::RecipientClass;
///
/// assert_ne!(RecipientClass::Listed, RecipientClass::Unlisted);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RecipientClass {
    /// Each required check passes, including the selected address kind and entry.
    Listed,
    /// A well-formed, verified recipient that fails a kind or entry requirement.
    Unlisted,
    /// A recipient the criterion cannot establish: a missing destination or
    /// asset, an unverified home domain, or an unsupported kind.
    Unverifiable,
}

impl RecipientClass {
    fn rank(self) -> u8 {
        match self {
            Self::Listed => 0,
            Self::Unlisted => 1,
            Self::Unverifiable => 2,
        }
    }

    /// Returns the stricter of two optional classes. A present class is
    /// stricter than an absent one.
    pub(crate) fn stricter(a: Option<Self>, b: Option<Self>) -> Option<Self> {
        match (a, b) {
            (Some(a), Some(b)) => Some(if b.rank() > a.rank() { b } else { a }),
            (a, None) => a,
            (None, b) => b,
        }
    }
}

/// How a `counterparty_allowlist` criterion treats a well-formed, verified
/// recipient outside its list.
///
/// A missing or unverified recipient never reaches the mode: it is refused
/// with the criterion's own denial in every mode.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum UnlistedMode {
    /// Refuse with the criterion's denial, as a criterion without the mode does.
    Deny,
    /// Require approval at any amount; every other criterion still applies.
    Approval,
    /// Admit the payment within a per-transaction and a rolling-window bound.
    Budget(UnlistedBudget),
}

/// The bounds of an unlisted-recipient budget.
///
/// # Examples
///
/// ```
/// use stellar_agent_core::policy::v1::criteria::counterparty_allowlist::UnlistedBudget;
/// use stellar_agent_core::policy::v1::criteria::per_period_cap::Window;
///
/// let budget = UnlistedBudget::new("native".into(), 10, 40, Window::parse("1d").unwrap());
/// assert_eq!(budget.per_tx_stroops(), 10);
/// assert_eq!(budget.per_period_stroops(), 40);
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnlistedBudget {
    asset: String,
    per_tx_stroops: i128,
    per_period_stroops: i128,
    window: Window,
}

impl UnlistedBudget {
    /// Constructs a budget of `per_tx_stroops` per call and
    /// `per_period_stroops` per `window` in `asset`.
    #[must_use]
    pub fn new(
        asset: String,
        per_tx_stroops: i128,
        per_period_stroops: i128,
        window: Window,
    ) -> Self {
        Self {
            asset,
            per_tx_stroops,
            per_period_stroops,
            window,
        }
    }

    /// Returns the budget asset identifier.
    #[must_use]
    pub fn asset(&self) -> &str {
        &self.asset
    }

    /// Returns the per-transaction bound in stroops.
    #[must_use]
    pub fn per_tx_stroops(&self) -> i128 {
        self.per_tx_stroops
    }

    /// Returns the rolling-window bound in stroops.
    #[must_use]
    pub fn per_period_stroops(&self) -> i128 {
        self.per_period_stroops
    }

    /// Returns the rolling window.
    #[must_use]
    pub fn window(&self) -> Window {
        self.window
    }

    /// The bucket every rule's unlisted budget in this asset and window
    /// shares, at scope specificity 1 as `per_period_cap` uses. Every
    /// spelling of the asset on the network of `network_passphrase`, its
    /// asset contract included, names one bucket.
    fn state_key(&self, profile_name: &str, network_passphrase: &str) -> StateKey {
        StateKey::new(
            profile_name,
            1,
            &format!(
                "unlisted:{}",
                total_budget_identity(&self.asset, network_passphrase)
            ),
            self.window.as_secs(),
        )
    }

    /// The limit every recorded entry carries, so the durable reservation
    /// write re-applies the rolling-window bound.
    fn window_limit(&self) -> WindowLimit {
        WindowLimit::Unlisted {
            asset: self.asset.clone(),
            window: self.window.label().to_owned(),
            max_stroops: self.per_period_stroops,
        }
    }
}

/// The fixed reason of an unlisted-recipient approval. It names no address.
const UNLISTED_APPROVAL_REASON: &str =
    "counterparty_allowlist: an unlisted recipient requires approval";

// ─────────────────────────────────────────────────────────────────────────────
// CounterpartyAllowlistCriterion
// ─────────────────────────────────────────────────────────────────────────────

/// Counterparty allowlist criterion.
///
/// Checks that the destination account or asset issuer is present in the
/// configured `allowlist`. Address kinds are alternatives; issuer and domain
/// checks are conjoined with them. The first denial follows `kinds`.
///
/// An optional [`UnlistedMode`] decides a call whose only failure is a
/// well-formed, verified recipient outside the list. Every other failure keeps
/// the criterion's first denial in every mode.
///
/// # Examples
///
/// ```
/// use stellar_agent_core::policy::v1::criteria::counterparty_allowlist::{
///     CounterpartyAllowlistCriterion, CounterpartyKind,
/// };
/// use stellar_agent_core::policy::v1::criteria::Criterion;
///
/// let criterion = CounterpartyAllowlistCriterion::new(
///     vec![CounterpartyKind::GAccount],
///     vec!["GA5ZSEJYB37JRC5AVCIA5MOP4RHTM335X2KGX3IHOJAPP5RE34K4KZVN".to_owned()],
/// );
/// assert_eq!(criterion.kind(), "counterparty_allowlist");
/// ```
#[derive(Debug, Clone)]
pub struct CounterpartyAllowlistCriterion {
    /// Counterparty dimensions to check.
    kinds: Vec<CounterpartyKind>,
    /// Approved counterparty entries.  For `G_ACCOUNT`/`C_ACCOUNT` these are
    /// strkeys; for `KNOWN_ISSUER` these are `"CODE:Gissuer"` strings.
    allowlist: Vec<String>,
    /// `KNOWN_ISSUER`-only opt-in: when `true`, evaluates every leg of the
    /// descriptor (debit and inflow alike) instead of debit legs only.  See
    /// the module-level `# KNOWN_ISSUER logic` section.  Defaults to `false`.
    gate_inflows: bool,
    /// The treatment of an unlisted recipient; `None` keeps the denial.
    unlisted: Option<UnlistedMode>,
}

impl CounterpartyAllowlistCriterion {
    /// Constructs a new [`CounterpartyAllowlistCriterion`] with `gate_inflows`
    /// defaulted to `false` (today's debit-only `KNOWN_ISSUER` scoping,
    /// unchanged). Use [`Self::with_gate_inflows`] to opt in.
    ///
    /// # Examples
    ///
    /// ```
    /// use stellar_agent_core::policy::v1::criteria::counterparty_allowlist::{
    ///     CounterpartyAllowlistCriterion, CounterpartyKind,
    /// };
    ///
    /// let criterion = CounterpartyAllowlistCriterion::new(
    ///     vec![CounterpartyKind::GAccount],
    ///     vec!["GA5ZSEJYB37JRC5AVCIA5MOP4RHTM335X2KGX3IHOJAPP5RE34K4KZVN".to_owned()],
    /// );
    /// ```
    #[must_use]
    pub fn new(kinds: Vec<CounterpartyKind>, allowlist: Vec<String>) -> Self {
        Self {
            kinds,
            allowlist,
            gate_inflows: false,
            unlisted: None,
        }
    }

    /// Sets the `KNOWN_ISSUER`-only `gate_inflows` opt-in.
    ///
    /// # Examples
    ///
    /// ```
    /// use stellar_agent_core::policy::v1::criteria::counterparty_allowlist::{
    ///     CounterpartyAllowlistCriterion, CounterpartyKind,
    /// };
    ///
    /// let criterion = CounterpartyAllowlistCriterion::new(
    ///     vec![CounterpartyKind::KnownIssuer],
    ///     vec!["USDC:GA5ZSEJYB37JRC5AVCIA5MOP4RHTM335X2KGX3IHOJAPP5RE34K4KZVN".to_owned()],
    /// )
    /// .with_gate_inflows(true);
    /// ```
    #[must_use]
    pub fn with_gate_inflows(mut self, gate_inflows: bool) -> Self {
        self.gate_inflows = gate_inflows;
        self
    }

    /// Sets the treatment of an unlisted recipient.
    ///
    /// # Examples
    ///
    /// ```
    /// use stellar_agent_core::policy::v1::criteria::counterparty_allowlist::{
    ///     CounterpartyAllowlistCriterion, CounterpartyKind, UnlistedMode,
    /// };
    ///
    /// let criterion = CounterpartyAllowlistCriterion::new(
    ///     vec![CounterpartyKind::GAccount],
    ///     vec!["GA5ZSEJYB37JRC5AVCIA5MOP4RHTM335X2KGX3IHOJAPP5RE34K4KZVN".to_owned()],
    /// )
    /// .with_unlisted(UnlistedMode::Approval);
    /// assert_eq!(criterion.unlisted(), Some(&UnlistedMode::Approval));
    /// ```
    #[must_use]
    pub fn with_unlisted(mut self, mode: UnlistedMode) -> Self {
        self.unlisted = Some(mode);
        self
    }

    /// Returns whether the `KNOWN_ISSUER`-only inflow-gating opt-in is set.
    #[must_use]
    pub fn gate_inflows(&self) -> bool {
        self.gate_inflows
    }

    /// Returns the treatment of an unlisted recipient, or `None` when the
    /// criterion carries no `unlisted` table.
    #[must_use]
    pub fn unlisted(&self) -> Option<&UnlistedMode> {
        self.unlisted.as_ref()
    }

    /// Returns the budget of a criterion in budget mode.
    fn budget(&self) -> Option<&UnlistedBudget> {
        match &self.unlisted {
            Some(UnlistedMode::Budget(budget)) => Some(budget),
            _ => None,
        }
    }

    /// Classifies the recipients of the call against this criterion's own
    /// list.
    ///
    /// Returns `None` unless the call carries resolved value effects. Debit
    /// legs only are classified, with the same per-kind checks the criterion
    /// applies. With no debit, address, issuer and domain kinds leave `Listed`;
    /// a reserved kind makes it `Unverifiable`. An M entry matches exactly,
    /// and a G entry covers its muxed destinations.
    ///
    /// # Errors
    ///
    /// Returns [`PolicyError::CriterionEvaluationFailed`] for a malformed
    /// destination strkey or asset issuer, as the criterion's evaluation does.
    pub fn recipient_class(
        &self,
        ctx: &EvalContext<'_>,
    ) -> Result<Option<RecipientClass>, PolicyError> {
        let ValueGate::Effects(effects) = classify_value(ctx) else {
            return Ok(None);
        };
        Ok(Some(self.classify_effects(ctx, effects)?.class))
    }
}

/// The result of an evaluation before it maps to the deny-only or the
/// decision interface.
enum Outcome {
    Pass,
    Deny(DenyReason),
    /// An unlisted recipient under `approval`, with the denial the deny-only
    /// interface returns.
    Escalate(DenyReason),
}

/// The classification of every leg of a call against one criterion.
struct Classification {
    /// The strictest class over the debit legs.
    class: RecipientClass,
    /// Whether an inflow leg fails the `gate_inflows` issuer check.
    inflow_denied: bool,
    /// The first denial in the configured order.
    denial: Option<DenyReason>,
}

impl Classification {
    fn new() -> Self {
        Self {
            class: RecipientClass::Listed,
            inflow_denied: false,
            denial: None,
        }
    }

    fn include(&mut self, check: Check, classify: bool, inflow: bool) {
        if classify && check.class().rank() > self.class.rank() {
            self.class = check.class();
        }
        let denial = check.denial();
        self.inflow_denied |= inflow && denial.is_some();
        if self.denial.is_none() {
            self.denial = denial;
        }
    }

    fn merge(&mut self, other: Self) {
        if other.class.rank() > self.class.rank() {
            self.class = other.class;
        }
        self.inflow_denied |= other.inflow_denied;
        if self.denial.is_none() {
            self.denial = other.denial;
        }
    }
}

/// The outcome of one counterparty check, with the denial it produces.
enum Check {
    Listed,
    Unlisted(DenyReason),
    Unverifiable(DenyReason),
}

impl Check {
    fn class(&self) -> RecipientClass {
        match self {
            Self::Listed => RecipientClass::Listed,
            Self::Unlisted(_) => RecipientClass::Unlisted,
            Self::Unverifiable(_) => RecipientClass::Unverifiable,
        }
    }

    fn denial(self) -> Option<DenyReason> {
        match self {
            Self::Listed => None,
            Self::Unlisted(denial) | Self::Unverifiable(denial) => Some(denial),
        }
    }
}

impl Criterion for CounterpartyAllowlistCriterion {
    fn kind(&self) -> &'static str {
        "counterparty_allowlist"
    }

    fn windowed(&self) -> bool {
        self.budget().is_some()
    }

    fn descriptors(&self) -> Vec<BucketDescriptor> {
        self.budget().map_or_else(Vec::new, |budget| {
            vec![
                BucketDescriptor::per_call(
                    BucketKind::UnlistedTransaction,
                    budget.asset(),
                    budget.per_tx_stroops(),
                ),
                BucketDescriptor::accumulating(
                    BucketKind::UnlistedPeriod,
                    budget.asset(),
                    budget.per_period_stroops(),
                    &StateKey::new(
                        "",
                        1,
                        &format!("unlisted:{}", asset_normalise(budget.asset())),
                        budget.window().as_secs(),
                    ),
                ),
            ]
        })
    }

    fn records_bundle_inners(&self) -> bool {
        self.budget().is_some()
    }

    /// Evaluates address alternatives once and conjoins the other checks.
    ///
    /// Returns `Ok(None)` when required checks pass or the budget admits the call.
    /// Returns `Ok(Some(DenyReason::CounterpartyDenied))` when a destination
    /// is not on the allowlist.
    /// `HOME_DOMAIN` is evaluated against the account's on-chain home domain via
    /// the identity view. Returns
    /// `Ok(Some(DenyReason::CounterpartyKindUnsupported))` when an unsupported
    /// kind (`SEP10_IDENTITY`, `ONE_TIME_ADDRESS`) is listed.
    ///
    /// Under `unlisted.mode = "approval"` an unlisted recipient returns the
    /// denial here; [`Criterion::evaluate_decision`] escalates it. Under
    /// `budget` an unlisted recipient passes within both bounds and returns
    /// [`DenyReason::UnlistedBudgetExceeded`] beyond either. On a protected
    /// profile [`Criterion::evaluate_decision`] escalates that excess.
    ///
    /// # Errors
    ///
    /// Returns [`PolicyError::CriterionEvaluationFailed`] when the destination
    /// field is missing or is not a valid strkey.
    fn evaluate(&self, ctx: &EvalContext<'_>) -> Result<Option<DenyReason>, PolicyError> {
        Ok(match self.outcome(ctx)? {
            Outcome::Pass => None,
            Outcome::Deny(denial) | Outcome::Escalate(denial) => Some(denial),
        })
    }

    /// Escalates an unlisted recipient under `approval`, and on a protected
    /// profile an unlisted payment beyond a budget bound, with the default
    /// approval lifetime and a fixed reason that names no address.
    fn evaluate_decision(&self, ctx: &EvalContext<'_>) -> Result<Decision, PolicyError> {
        Ok(match self.outcome(ctx)? {
            Outcome::Pass => Decision::Allow,
            Outcome::Deny(denial) => Decision::Deny(denial),
            Outcome::Escalate(_) => Decision::RequireApproval(
                ApprovalRequest::new(String::new(), DEFAULT_APPROVAL_TTL_SECONDS)
                    .with_reason(UNLISTED_APPROVAL_REASON.to_owned()),
            ),
        })
    }

    /// Accumulates an unlisted inner's transfer into the budget's bundle
    /// overlay, under the key the budget check reads.
    ///
    /// The inner is classified against the list without account views, as the
    /// bundle evaluation checks it. A listed inner consumes no budget.
    fn accumulate_overlay(
        &self,
        ctx: &EvalContext<'_>,
        inner: &InnerOpDescriptor,
        overlay: &mut BundleStateOverlay,
    ) {
        let Some(budget) = self.budget() else {
            return;
        };
        let InnerOpDescriptor::TokenTransfer { asset, amount, .. } = inner else {
            return;
        };
        let inner_ctx = EvalContext {
            tool: ctx.tool,
            args: ctx.args,
            profile_name: ctx.profile_name,
            profile: ctx.profile,
            value: value_class_for_inner(inner),
            account_view: None,
            identity_view: None,
            quorum: None,
            counterparty_cache: None,
            sep10_sessions: None,
            sep45_sessions: None,
            state_store: ctx.state_store,
            bundle: None,
            policy_digest: ctx.policy_digest,
            provisional: ctx.provisional,
            now_ms: ctx.now_ms,
        };
        if !matches!(
            self.recipient_class(&inner_ctx),
            Ok(Some(RecipientClass::Unlisted))
        ) {
            return;
        }
        if !assets_equivalent(
            &asset_normalise(asset),
            &asset_normalise(budget.asset()),
            &ctx.profile.network_passphrase,
        ) {
            return;
        }
        overlay.accumulate(
            budget.state_key(ctx.profile_name, &ctx.profile.network_passphrase),
            *amount,
        );
    }

    /// Records the confirmed debit to unlisted recipients into the budget's
    /// window, under the key the budget check reads.
    fn record_confirmed(&self, ctx: &EvalContext<'_>) -> Result<Vec<WindowEntry>, PolicyError> {
        if self.budget().is_none() {
            return Ok(Vec::new());
        }
        let now_ms = ctx.now_ms;
        let entry = self.size(ctx, now_ms)?;
        if let Some(entry) = &entry {
            ctx.state_store
                .append(entry.key(), entry.timestamp_ms(), entry.amount())
                .map_err(|error| PolicyError::CriterionEvaluationFailed {
                    detail: format!(
                        "counterparty_allowlist: record_confirmed state store error: {error}"
                    ),
                })?;
        }
        Ok(entry.into_iter().collect())
    }

    /// Sizes the budget entry of a call the evaluation classified `Unlisted`.
    ///
    /// Reads the class the evaluation carried on the effects and never
    /// classifies again; a listed call sizes no entry.
    ///
    /// # Errors
    ///
    /// Returns [`PolicyError::CriterionEvaluationFailed`] when the effects
    /// carry no recipient class, and [`PolicyError::AccountingOverflow`]
    /// when the debit legs overflow their sum. A negative contributing debit
    /// returns [`PolicyError::AccountingInvalid`].
    fn size(&self, ctx: &EvalContext<'_>, now_ms: u64) -> Result<Option<WindowEntry>, PolicyError> {
        let Some(budget) = self.budget() else {
            return Ok(None);
        };
        let ValueClass::Value(effects) = &ctx.value else {
            return Ok(None);
        };
        match effects.recipient_class() {
            None => {
                return Err(PolicyError::CriterionEvaluationFailed {
                    detail: format!(
                        "counterparty_allowlist: sizing the unlisted budget for tool '{}' \
                         requires the evaluated recipient class",
                        ctx.tool.name
                    ),
                });
            }
            Some(RecipientClass::Unlisted) => {}
            Some(RecipientClass::Listed | RecipientClass::Unverifiable) => return Ok(None),
        }
        let budget_asset = asset_normalise(budget.asset());
        let mut matched = false;
        let mut sum: i128 = 0;
        for leg in effects.legs() {
            if !leg.kind.carries_debit() {
                continue;
            }
            let Some(leg_asset) = leg.asset.as_deref() else {
                continue;
            };
            if !assets_equivalent(leg_asset, &budget_asset, &ctx.profile.network_passphrase) {
                continue;
            }
            let Some(amount) = leg.amount else {
                continue;
            };
            if amount < 0 {
                return Err(PolicyError::AccountingInvalid);
            }
            matched = true;
            sum = sum
                .checked_add(amount)
                .ok_or(PolicyError::AccountingOverflow)?;
        }
        if !matched {
            return Ok(None);
        }
        Ok(Some(WindowEntry::new(
            budget.state_key(ctx.profile_name, &ctx.profile.network_passphrase),
            now_ms,
            sum,
            budget.window_limit(),
        )))
    }
}

impl CounterpartyAllowlistCriterion {
    /// Evaluates the call: the per-kind checks in order, then the unlisted
    /// mode for a call whose only failure is an unlisted debit recipient.
    fn outcome(&self, ctx: &EvalContext<'_>) -> Result<Outcome, PolicyError> {
        // Opaque effects and missing value effects refuse. Calls classified
        // as not applicable use raw arguments and keep denials in every mode.
        let effects = match classify_value(ctx) {
            ValueGate::Deny(reason) => return Ok(Outcome::Deny(reason)),
            ValueGate::Effects(effects) => effects,
            ValueGate::NotApplicable => {
                for kind in self.check_kinds() {
                    if let Some(deny) = self.evaluate_kind(kind, ctx)? {
                        return Ok(Outcome::Deny(deny));
                    }
                }
                return Ok(Outcome::Pass);
            }
        };

        let mut classification = Classification::new();
        for kind in self.check_kinds() {
            classification.merge(self.evaluate_kind_over_effects(kind, ctx, effects)?);
            if matches!(self.unlisted, None | Some(UnlistedMode::Deny))
                && let Some(denial) = classification.denial.take()
            {
                return Ok(Outcome::Deny(denial));
            }
        }
        let Some(denial) = classification.denial else {
            return Ok(Outcome::Pass);
        };
        if classification.class != RecipientClass::Unlisted || classification.inflow_denied {
            return Ok(Outcome::Deny(denial));
        }
        let mode = self.unlisted.as_ref().unwrap_or(&UnlistedMode::Deny);
        match mode {
            UnlistedMode::Approval => Ok(Outcome::Escalate(denial)),
            UnlistedMode::Budget(budget) => self.check_budget(ctx, effects, budget, denial),
            UnlistedMode::Deny => Ok(Outcome::Deny(denial)),
        }
    }

    /// Checks an unlisted call against both budget bounds.
    ///
    /// The attempt sums the debit legs in the budget asset. A debit leg in
    /// another asset, or without an asset, keeps the criterion's denial. The
    /// recorded window, the bundle overlay, and the attempt sum without
    /// overflow before either bound applies. A call beyond a bound escalates
    /// when the profile's effective requirements are protected, and is denied
    /// under standard requirements. This decision grants no signing authority.
    ///
    /// # Errors
    ///
    /// [`PolicyError::AccountingOverflow`] when a sum overflows, or
    /// [`PolicyError::AccountingInvalid`] for a negative accounting contributor.
    fn check_budget(
        &self,
        ctx: &EvalContext<'_>,
        effects: &ValueEffects,
        budget: &UnlistedBudget,
        denial: DenyReason,
    ) -> Result<Outcome, PolicyError> {
        let budget_asset = asset_normalise(budget.asset());
        let mut attempted_stroops: i128 = 0;
        for leg in effects.legs() {
            if !leg.kind.carries_debit() {
                continue;
            }
            let Some(leg_asset) = leg.asset.as_deref() else {
                return Ok(Outcome::Deny(denial));
            };
            if !assets_equivalent(leg_asset, &budget_asset, &ctx.profile.network_passphrase) {
                return Ok(Outcome::Deny(denial));
            }
            let amount = leg
                .amount
                .ok_or_else(|| PolicyError::CriterionEvaluationFailed {
                    detail: format!(
                        "counterparty_allowlist: unresolvable amount for a debit leg of tool '{}'",
                        ctx.tool.name
                    ),
                })?;
            if amount < 0 {
                return Err(PolicyError::AccountingInvalid);
            }
            attempted_stroops = attempted_stroops
                .checked_add(amount)
                .ok_or(PolicyError::AccountingOverflow)?;
        }

        let state_key = budget.state_key(ctx.profile_name, &ctx.profile.network_passphrase);
        let (window_used_stroops, _) = ctx
            .state_store
            .query_window(&state_key, ctx.now_ms)
            .map_err(|e| match e {
                StateStoreError::SumOverflow => PolicyError::AccountingOverflow,
                StateStoreError::NegativeAmount => PolicyError::AccountingInvalid,
                e => PolicyError::CriterionEvaluationFailed {
                    detail: format!("counterparty_allowlist: state store error: {e}"),
                },
            })?;
        let bundle_accumulated_stroops = ctx
            .bundle
            .map(|view| view.overlay.checked_get(&state_key))
            .unwrap_or(Some(0))
            .ok_or(PolicyError::AccountingOverflow)?;
        let would_use = window_used_stroops
            .checked_add(bundle_accumulated_stroops)
            .and_then(|used| used.checked_add(attempted_stroops))
            .ok_or(PolicyError::AccountingOverflow)?;
        let exceeded = |bound, max_stroops| {
            let denial = DenyReason::UnlistedBudgetExceeded {
                asset: budget.asset().to_owned(),
                bound,
                max_stroops,
                attempted_stroops,
            };
            if ctx.profile.protection_requirements().is_protected() {
                Outcome::Escalate(denial)
            } else {
                Outcome::Deny(denial)
            }
        };
        if attempted_stroops > budget.per_tx_stroops() {
            return Ok(exceeded(UnlistedBound::PerTx, budget.per_tx_stroops()));
        }
        if would_use > budget.per_period_stroops() {
            return Ok(exceeded(
                UnlistedBound::PerPeriod,
                budget.per_period_stroops(),
            ));
        }
        Ok(Outcome::Pass)
    }

    /// Classifies every leg of `effects` against each configured kind.
    fn classify_effects(
        &self,
        ctx: &EvalContext<'_>,
        effects: &ValueEffects,
    ) -> Result<Classification, PolicyError> {
        let mut classification = Classification::new();
        let has_debit = effects.legs().iter().any(|leg| leg.kind.carries_debit());
        for kind in self.check_kinds() {
            if *kind == CounterpartyKind::HomeDomain && !has_debit {
                continue;
            }
            classification.merge(self.evaluate_kind_over_effects(kind, ctx, effects)?);
        }
        Ok(classification)
    }

    /// Keeps one address check at the first address kind's position.
    fn check_kinds(&self) -> impl Iterator<Item = &CounterpartyKind> {
        let mut address_seen = false;
        self.kinds.iter().filter(move |kind| {
            if matches!(
                kind,
                CounterpartyKind::GAccount | CounterpartyKind::CAccount
            ) {
                let first = !address_seen;
                address_seen = true;
                first
            } else {
                true
            }
        })
    }

    /// Dispatches raw arguments when value classification is not applicable.
    fn evaluate_kind(
        &self,
        kind: &CounterpartyKind,
        ctx: &EvalContext<'_>,
    ) -> Result<Option<DenyReason>, PolicyError> {
        match kind {
            CounterpartyKind::GAccount | CounterpartyKind::CAccount => {
                let destination = resolve_destination(ctx)?;
                Ok(self
                    .address_check(ctx, kind, Some(destination.as_str()))?
                    .denial())
            }
            CounterpartyKind::KnownIssuer => self.check_known_issuer(ctx),
            CounterpartyKind::HomeDomain => Ok(self.home_domain_check(ctx).denial()),
            unsupported => Ok(Some(DenyReason::CounterpartyKindUnsupported {
                kind: unsupported.tag().to_owned(),
            })),
        }
    }

    /// Checks one dimension over the effects, retaining its first denial.
    /// Address and issuer checks classify debit legs. A domain check can deny
    /// without a debit, and reserved kinds always classify as unverifiable.
    fn evaluate_kind_over_effects(
        &self,
        kind: &CounterpartyKind,
        ctx: &EvalContext<'_>,
        effects: &ValueEffects,
    ) -> Result<Classification, PolicyError> {
        let mut result = Classification::new();
        match kind {
            CounterpartyKind::GAccount | CounterpartyKind::CAccount => {
                for leg in effects.legs().iter().filter(|leg| leg.kind.carries_debit()) {
                    result.include(
                        self.address_check(ctx, kind, leg.destination.as_deref())?,
                        true,
                        false,
                    );
                }
            }
            CounterpartyKind::KnownIssuer => {
                for leg in effects.legs() {
                    let debit = leg.kind.carries_debit();
                    if debit || self.gate_inflows {
                        result.include(self.known_issuer_leg(ctx, leg, debit)?, debit, !debit);
                    }
                }
            }
            CounterpartyKind::HomeDomain => {
                let has_debit = effects.legs().iter().any(|leg| leg.kind.carries_debit());
                result.include(self.home_domain_check(ctx), has_debit, false);
            }
            unsupported => result.include(
                Check::Unverifiable(DenyReason::CounterpartyKindUnsupported {
                    kind: unsupported.tag().to_owned(),
                }),
                true,
                false,
            ),
        }
        Ok(result)
    }

    /// Matches a destination's kind and its exact string or base address.
    /// `first_address_kind` is the address kind [`Self::check_kinds`] keeps;
    /// a missing destination is unverifiable and carries its tag.
    fn address_check(
        &self,
        ctx: &EvalContext<'_>,
        first_address_kind: &CounterpartyKind,
        destination: Option<&str>,
    ) -> Result<Check, PolicyError> {
        #[cfg(test)]
        ADDRESS_CHECK_RUNS.with(|runs| runs.set(runs.get() + 1));
        let Some(destination) = destination else {
            return Ok(Check::Unverifiable(DenyReason::CounterpartyDenied {
                kind: first_address_kind.tag().to_owned(),
                value: String::new(),
            }));
        };
        let (kind, base) = destination_form(destination).ok_or_else(|| {
            let field = if matches!(classify_value(ctx), ValueGate::Effects(_)) {
                "the destination of a debit leg"
            } else {
                "'destination'"
            };
            PolicyError::CriterionEvaluationFailed {
                detail: format!(
                    "counterparty_allowlist: {field} for tool '{}' is not a G, M, C, or W strkey",
                    ctx.tool.name
                ),
            }
        })?;
        if self.kinds.contains(&kind)
            && self
                .allowlist
                .iter()
                .any(|entry| entry == destination || *entry == base)
        {
            Ok(Check::Listed)
        } else {
            Ok(Check::Unlisted(DenyReason::CounterpartyDenied {
                kind: kind.tag().to_owned(),
                value: destination.to_owned(),
            }))
        }
    }

    /// Classifies one present destination; a present destination never reads
    /// the missing-destination tag, so any address kind serves.
    #[cfg(test)]
    pub(crate) fn address_class_for_test(
        &self,
        ctx: &EvalContext<'_>,
        destination: &str,
    ) -> Result<RecipientClass, PolicyError> {
        self.address_check(ctx, &CounterpartyKind::GAccount, Some(destination))
            .map(|check| check.class())
    }

    /// Checks one leg's asset issuer against the allowlist.
    fn known_issuer_leg(
        &self,
        ctx: &EvalContext<'_>,
        leg: &ValueLeg,
        is_debit: bool,
    ) -> Result<Check, PolicyError> {
        // A checked leg whose asset the dispatch site could not resolve
        // cannot be checked against the issuer allowlist, so it denies
        // fail-closed, mirroring the None-destination
        // posture in `address_check`. A `None` here is never a
        // silent pass, for either direction.
        let Some(asset_str) = leg.asset.as_deref() else {
            return Ok(Check::Unverifiable(DenyReason::CounterpartyDenied {
                kind: "KNOWN_ISSUER".to_owned(),
                value: if is_debit {
                    String::new()
                } else {
                    "inflow leg carries no resolvable asset".to_owned()
                },
            }));
        };
        if asset_str.eq_ignore_ascii_case("native") || asset_str.eq_ignore_ascii_case("xlm") {
            return Ok(Check::Listed);
        }

        let issuer = parse_asset_issuer(asset_str, ctx)?;

        let on_list = self.allowlist.iter().any(|entry| {
            if let Some(list_issuer) = entry.split_once(':').map(|(_, i)| i) {
                list_issuer == issuer
            } else {
                entry == &issuer
            }
        });

        if on_list {
            Ok(Check::Listed)
        } else {
            Ok(Check::Unlisted(DenyReason::CounterpartyDenied {
                kind: "KNOWN_ISSUER".to_owned(),
                value: if is_debit {
                    issuer
                } else {
                    format!("inflow leg issuer {issuer} not allowlisted")
                },
            }))
        }
    }

    fn check_known_issuer(&self, ctx: &EvalContext<'_>) -> Result<Option<DenyReason>, PolicyError> {
        let asset_str = match resolve_asset(ctx) {
            None => return Ok(None), // no asset field; criterion does not apply
            Some(s) => s,
        };

        // Native asset has no issuer to check.
        if asset_str.eq_ignore_ascii_case("native") || asset_str.eq_ignore_ascii_case("xlm") {
            return Ok(None);
        }

        // Non-native: parse "CODE:Gissuer".
        let issuer = parse_asset_issuer(&asset_str, ctx)?;

        // Check the issuer against the allowlist, which stores entries as
        // "CODE:Gissuer".  We match on the issuer portion of each allowlist
        // entry and also support bare G-strkey entries.
        let on_list = self.allowlist.iter().any(|entry| {
            if let Some(list_issuer) = entry.split_once(':').map(|(_, i)| i) {
                list_issuer == issuer
            } else {
                // Bare G-strkey entry.
                entry == &issuer
            }
        });

        if !on_list {
            return Ok(Some(DenyReason::CounterpartyDenied {
                kind: "KNOWN_ISSUER".to_owned(),
                value: issuer,
            }));
        }

        Ok(None)
    }

    /// Checks the destination account's `home_domain` against the allowlist,
    /// requiring a VERIFIED (not merely self-asserted) domain-account binding.
    ///
    /// See the module-level `# HOME_DOMAIN logic — trust model` section for
    /// the full 5-step rationale. Reads `home_domain` via
    /// [`crate::policy::v1::AccountIdentityView::home_domain`] (supplied in
    /// [`EvalContext::identity_view`]) and cross-checks it against
    /// [`EvalContext::counterparty_cache`]. Every failure mode denies with
    /// [`DenyReason::CounterpartyDenied`] and `kind = "HOME_DOMAIN"`; the
    /// `value` field distinguishes which step failed for operator triage.
    /// Every unverified step is `Unverifiable`; only a verified domain outside
    /// the allowlist is `Unlisted`.
    fn home_domain_check(&self, ctx: &EvalContext<'_>) -> Check {
        fn deny(value: impl Into<String>) -> DenyReason {
            DenyReason::CounterpartyDenied {
                kind: "HOME_DOMAIN".to_owned(),
                value: value.into(),
            }
        }

        // Step 1: retrieve the (self-asserted) home_domain from the identity
        // view. AccountIdentityView has no default home_domain()
        // implementation, so forgetting to implement it at the dispatch site
        // is a compile error.
        let Some(identity) = ctx.identity_view else {
            return Check::Unverifiable(deny(String::new()));
        };
        let Some(resolved) = identity.home_domain() else {
            return Check::Unverifiable(deny(String::new()));
        };

        // Step 2: strict-ASCII enforcement — the homoglyph defence. If the
        // resolved home_domain contains non-ASCII bytes (e.g. Cyrillic
        // lookalikes, digit substitutions encoded outside the ASCII range),
        // the domain cannot satisfy any allowlist entry and is immediately
        // denied. Non-ASCII bytes are REDACTED from the value to avoid leaking
        // potentially sensitive data in error/audit envelopes.
        if !resolved.bytes().all(|b| b.is_ascii()) {
            return Check::Unverifiable(deny("<non-ascii-redacted>"));
        }

        // Case-insensitive ASCII comparison per RFC 4343. Lowercase the
        // resolved home_domain so that on-chain entries like "Circle.com"
        // correctly match a "circle.com" allowlist/cache entry. The homoglyph
        // defence is not relaxed: Cyrillic lookalikes were already rejected
        // above; only ASCII-lowercase normalisation is applied here.
        let resolved_lower = resolved.to_ascii_lowercase();

        // Step 3: domain verification. `has_resolved` proves the wallet
        // operator independently fetched a real stellar.toml at this domain —
        // it does NOT (by itself) prove this specific account belongs to it,
        // since the cache is keyed by domain alone.
        let Some(cache) = ctx.counterparty_cache else {
            return Check::Unverifiable(deny(format!(
                "{resolved_lower}: not verified (counterparty cache not populated)"
            )));
        };
        if !cache.has_resolved(&resolved_lower) {
            return Check::Unverifiable(deny(format!(
                "{resolved_lower}: not verified (no live entry in the counterparty cache; \
                 run `stellar-agent counterparty refresh {resolved_lower}`)"
            )));
        }

        // Step 4: account-listing verification — the bidirectional half of
        // the proof. Closes the gap step 3 alone would leave open: without
        // this, any account could self-assert an ALREADY-cached, legitimate
        // operator's home_domain and pass, since has_resolved does not
        // distinguish which account a resolved domain belongs to.
        if !cache.is_account_listed(&resolved_lower, identity.account_id()) {
            return Check::Unverifiable(deny(format!(
                "{resolved_lower}: not verified (account not listed by domain's stellar.toml)"
            )));
        }

        // Step 5: only a VERIFIED domain is checked against the operator's
        // allowlist. A verified-but-non-allowlisted domain still denies, with
        // a distinct value text from every unverified-domain deny above.
        if !self.allowlist.iter().any(|entry| entry == &resolved_lower) {
            return Check::Unlisted(deny(resolved_lower));
        }

        Check::Listed
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// Helpers
// ─────────────────────────────────────────────────────────────────────────────

/// Identifies a destination's kind and base address.
pub(crate) fn destination_form(d: &str) -> Option<(CounterpartyKind, String)> {
    match Strkey::from_string(d).ok()? {
        Strkey::PublicKeyEd25519(_) => Some((CounterpartyKind::GAccount, d.to_owned())),
        Strkey::MuxedAccountEd25519(m) => Some((
            CounterpartyKind::GAccount,
            format!("{}", PublicKey(m.ed25519)),
        )),
        Strkey::Contract(_) => Some((CounterpartyKind::CAccount, d.to_owned())),
        Strkey::MuxedContract(w) => Some((
            CounterpartyKind::CAccount,
            format!("{}", stellar_strkey::Contract(w.contract_id)),
        )),
        Strkey::PreAuthTx(_) => None,
        Strkey::HashX(_) => None,
        Strkey::SignedPayloadEd25519(_) => None,
        Strkey::LiquidityPool(_) => None,
        Strkey::ClaimableBalance(_) => None,
    }
}

/// Resolves the counterparty destination for the current call from raw
/// `ctx.args`.
///
/// The raw path serves read-only registry tools, Friendbot, rule creation,
/// and toolset actions whose outer gate carries no payment effects.
/// Exempted opaque SEP-43 calls, undecodable staged pay or claim envelopes,
/// and exempted generic bundle inners also reach it. They have no destination
/// and refuse because no evaluated recipient or amount binds their signing.
///
/// # Errors
///
/// Returns [`PolicyError::CriterionEvaluationFailed`] when the destination is
/// missing or not a string.
fn resolve_destination(ctx: &EvalContext<'_>) -> Result<String, PolicyError> {
    extract_string_field(ctx, "destination")
}

/// Resolves the asset for the KNOWN_ISSUER check from raw `ctx.args`.
///
/// `None` means the criterion does not apply, matching an absent
/// `args["asset"]`. See [`resolve_destination`] for why this path is reached
/// only for tools not classified as value-moving.
fn resolve_asset(ctx: &EvalContext<'_>) -> Option<String> {
    ctx.args
        .get("asset")
        .and_then(|v| v.as_str())
        .map(str::to_owned)
}

fn extract_string_field(ctx: &EvalContext<'_>, field: &str) -> Result<String, PolicyError> {
    ctx.args
        .get(field)
        .and_then(|v| v.as_str())
        .map(str::to_owned)
        .ok_or_else(|| PolicyError::CriterionEvaluationFailed {
            detail: format!(
                "counterparty_allowlist: missing or non-string field '{}' \
                 in args for tool '{}'",
                field, ctx.tool.name
            ),
        })
}

/// Parses `"CODE:G…ISSUER"` and returns the issuer G-strkey.
///
/// A refusal names the check, the expected form and the tool; the asset
/// string and the strkey parser's error stay out of the detail, because the
/// asset comes from the tool arguments and a refused value can hold a seed
/// or a credential.
fn parse_asset_issuer(asset_str: &str, ctx: &EvalContext<'_>) -> Result<String, PolicyError> {
    let issuer = asset_str.split_once(':').map(|(_, i)| i).ok_or_else(|| {
        PolicyError::CriterionEvaluationFailed {
            detail: format!(
                "counterparty_allowlist: non-native asset must be in CODE:Gissuer format for tool '{}'",
                ctx.tool.name
            ),
        }
    })?;

    // Validate the issuer is a proper G-strkey.
    PublicKey::from_string(issuer).map_err(|_| PolicyError::CriterionEvaluationFailed {
        detail: format!(
            "counterparty_allowlist: asset issuer must be a valid G-strkey for tool '{}'",
            ctx.tool.name
        ),
    })?;

    Ok(issuer.to_owned())
}

// ─────────────────────────────────────────────────────────────────────────────
// Tests
// ─────────────────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    #![allow(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        reason = "test-only; panics acceptable in unit tests"
    )]

    use serde_json::json;

    use super::*;
    use stellar_strkey::{Contract, ed25519::MuxedAccount};

    fn key_g() -> String {
        format!("{}", PublicKey([1; 32]))
    }
    fn key_i() -> String {
        format!("{}", PublicKey([2; 32]))
    }
    fn key_c() -> String {
        format!("{}", Contract([3; 32]))
    }
    fn key_m(id: u64) -> String {
        format!(
            "{}",
            MuxedAccount {
                ed25519: [1; 32],
                id
            }
        )
    }

    fn key_w(contract: u8, id: u64) -> String {
        format!(
            "{}",
            stellar_strkey::MuxedContract {
                contract_id: [contract; 32],
                id
            }
        )
    }

    #[test]
    #[serial_test::serial]
    fn muxed_payment_decoder_keeps_exact_destination() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        use stellar_xdr::*;
        let envelope = TransactionEnvelope::Tx(TransactionV1Envelope {
            tx: Transaction {
                operations: vec![Operation {
                    source_account: None,
                    body: OperationBody::Payment(PaymentOp {
                        destination: stellar_xdr::MuxedAccount::MuxedEd25519(
                            MuxedAccountMed25519 {
                                id: 7,
                                ed25519: Uint256([1; 32]),
                            },
                        ),
                        asset: Asset::Native,
                        amount: 1,
                    }),
                }]
                .try_into()
                .unwrap(),
                ..Default::default()
            },
            ..Default::default()
        })
        .to_xdr_base64(Limits::none())
        .unwrap();
        let args =
            crate::envelope_decode::decode_authoritative_args(&envelope, "stellar_pay_commit")
                .unwrap();
        assert_eq!(args["destination"], key_m(7));
        for (entry, class) in [
            (key_g(), RecipientClass::Listed),
            (key_m(7), RecipientClass::Listed),
            (key_m(8), RecipientClass::Unlisted),
        ] {
            let criterion =
                criterion_of(&[CounterpartyKind::GAccount], &[entry], UnlistedMode::Deny);
            in_ctx(
                pay_value(args["destination"].as_str(), "native"),
                args.clone(),
                |ctx| assert_eq!(criterion.recipient_class(ctx).unwrap(), Some(class)),
            );
        }
    }

    #[test]
    #[serial_test::serial]
    fn muxed_contract_base_and_exact_entries_match_on_both_paths() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        use RecipientClass::{Listed, Unlisted};
        for (list, classes) in [
            (vec![key_c()], [Listed, Listed, Unlisted, Listed]),
            (vec![key_w(3, 7)], [Listed, Unlisted, Unlisted, Unlisted]),
            (vec![key_w(3, 7).to_ascii_lowercase()], [Unlisted; 4]),
            (vec![], [Unlisted; 4]),
        ] {
            let criterion = criterion_of(&[CounterpartyKind::CAccount], &list, UnlistedMode::Deny);
            for (destination, class) in [key_w(3, 7), key_w(3, 8), key_w(4, 7), key_c()]
                .into_iter()
                .zip(classes)
            {
                for value in [
                    pay_value(Some(&destination), "native"),
                    ValueClass::ReadOnly,
                ] {
                    in_ctx(value, json!({"destination": destination}), |ctx| {
                        assert_eq!(
                            criterion.address_class_for_test(ctx, &destination).unwrap(),
                            class
                        );
                        let expected = if class == Listed {
                            Decision::Allow
                        } else {
                            counterparty_denial("C_ACCOUNT", &destination)
                        };
                        assert_eq!(
                            criterion.evaluate_decision(ctx).unwrap(),
                            expected,
                            "{list:?} {destination}"
                        );
                    });
                }
            }
        }
    }

    #[test]
    #[serial_test::serial]
    fn muxed_contract_own_kind_and_unlisted_modes() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        for mode in every_mode() {
            let criterion =
                criterion_of(&[CounterpartyKind::GAccount], &[key_w(3, 7)], mode.clone());
            in_ctx(pay_value(Some(&key_w(3, 7)), "native"), json!({}), |ctx| {
                assert_eq!(
                    criterion.recipient_class(ctx).unwrap(),
                    Some(RecipientClass::Unlisted)
                );
                match mode {
                    UnlistedMode::Deny => assert_eq!(
                        criterion.evaluate_decision(ctx).unwrap(),
                        counterparty_denial("C_ACCOUNT", &key_w(3, 7))
                    ),
                    UnlistedMode::Approval => assert!(matches!(
                        criterion.evaluate_decision(ctx).unwrap(),
                        Decision::RequireApproval(_)
                    )),
                    UnlistedMode::Budget(_) => {
                        assert_eq!(criterion.evaluate_decision(ctx).unwrap(), Decision::Allow);
                        let mut value = pay_value(Some(&key_w(3, 7)), "native");
                        if let ValueClass::Value(effects) = &mut value {
                            *effects = effects
                                .clone()
                                .with_recipient_class(Some(RecipientClass::Unlisted));
                        }
                        in_ctx(value, json!({}), |sized| {
                            assert!(criterion.size(sized, 0).unwrap().is_some())
                        });
                    }
                }
            });
        }
    }

    #[test]
    #[serial_test::serial]
    fn muxed_contract_preserves_non_address_conjunctions() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        use crate::policy::v1::value::ActionKind;
        for mode in every_mode() {
            for kinds in [
                vec![],
                vec![CounterpartyKind::CAccount],
                vec![CounterpartyKind::CAccount, CounterpartyKind::KnownIssuer],
                vec![CounterpartyKind::CAccount, CounterpartyKind::HomeDomain],
            ] {
                let criterion = criterion_of(&kinds, &[key_c()], mode.clone());
                for (action, asset) in [
                    (ActionKind::Payment, "native".to_owned()),
                    (ActionKind::Payment, format!("USD:{}", key_i())),
                    (ActionKind::Claim, "native".to_owned()),
                    (ActionKind::Trustline, "native".to_owned()),
                ] {
                    let evaluate = |destination: String| {
                        in_ctx(
                            ValueClass::single(ValueLeg {
                                kind: action,
                                destination: Some(destination),
                                amount: Some(1),
                                asset: Some(asset.clone()),
                            }),
                            json!({}),
                            |ctx| {
                                (
                                    criterion.recipient_class(ctx).unwrap(),
                                    criterion.evaluate_decision(ctx).unwrap(),
                                )
                            },
                        )
                    };
                    assert_eq!(evaluate(key_w(3, 7)), evaluate(key_c()), "{kinds:?}");
                }
            }
        }
    }
    fn pay_value(destination: Option<&str>, asset: &str) -> ValueClass {
        ValueClass::single(ValueLeg {
            kind: crate::policy::v1::value::ActionKind::Payment,
            destination: destination.map(str::to_owned),
            amount: Some(1),
            asset: Some(asset.to_owned()),
        })
    }
    #[allow(
        clippy::needless_pass_by_value,
        reason = "the fixture owns the context inputs"
    )]
    fn in_ctx<T>(
        value: ValueClass,
        args: serde_json::Value,
        f: impl FnOnce(&EvalContext<'_>) -> T,
    ) -> T {
        let tool = make_tool("registry_read");
        let profile = make_profile();
        let store = PolicyStateStore::new();
        let ctx = EvalContext::new(
            &tool,
            &args,
            "operator",
            &profile,
            &store,
            1_700_000_000_000,
        )
        .with_value(value);
        f(&ctx)
    }
    fn criterion_of(
        kinds: &[CounterpartyKind],
        list: &[String],
        mode: UnlistedMode,
    ) -> CounterpartyAllowlistCriterion {
        CounterpartyAllowlistCriterion::new(kinds.to_vec(), list.to_vec()).with_unlisted(mode)
    }
    fn every_mode() -> [UnlistedMode; 3] {
        [
            UnlistedMode::Deny,
            UnlistedMode::Approval,
            UnlistedMode::Budget(UnlistedBudget::new(
                "native".into(),
                10,
                20,
                Window::parse("1d").unwrap(),
            )),
        ]
    }
    fn counterparty_denial(kind: &str, value: &str) -> Decision {
        Decision::Deny(DenyReason::CounterpartyDenied {
            kind: kind.into(),
            value: value.into(),
        })
    }

    #[test]
    #[serial_test::serial]
    fn g_and_c_alternatives_are_both_listed() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let criterion = criterion_of(
            &[CounterpartyKind::GAccount, CounterpartyKind::CAccount],
            &[key_g(), key_c()],
            UnlistedMode::Deny,
        );
        for d in [key_g(), key_c()] {
            in_ctx(pay_value(Some(&d), "native"), json!({}), |ctx| {
                assert_eq!(
                    criterion.recipient_class(ctx).unwrap(),
                    Some(RecipientClass::Listed)
                );
                assert_eq!(criterion.evaluate_decision(ctx).unwrap(), Decision::Allow);
            });
        }
    }

    #[test]
    #[serial_test::serial]
    fn unselected_kind_destination_escalates_under_approval() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let criterion = criterion_of(
            &[CounterpartyKind::GAccount],
            &[key_g()],
            UnlistedMode::Approval,
        );
        in_ctx(pay_value(Some(&key_c()), "native"), json!({}), |ctx| {
            assert!(matches!(
                criterion.evaluate_decision(ctx).unwrap(),
                Decision::RequireApproval(_)
            ));
        });
    }

    #[test]
    #[serial_test::serial]
    fn same_payload_does_not_match_across_forms() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        for (kind, entry, destination) in [
            (
                CounterpartyKind::CAccount,
                key_g(),
                format!("{}", Contract([1; 32])),
            ),
            (
                CounterpartyKind::GAccount,
                format!("{}", Contract([1; 32])),
                key_g(),
            ),
        ] {
            let criterion = criterion_of(&[kind], &[entry], UnlistedMode::Deny);
            in_ctx(pay_value(Some(&destination), "native"), json!({}), |ctx| {
                assert_eq!(
                    criterion.recipient_class(ctx).unwrap(),
                    Some(RecipientClass::Unlisted)
                );
            });
        }
    }

    #[test]
    #[serial_test::serial]
    fn muxed_destination_matches_base_g_on_both_paths() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let criterion = criterion_of(
            &[CounterpartyKind::GAccount],
            &[key_g()],
            UnlistedMode::Deny,
        );
        for id in [0, 7, u64::MAX] {
            for value in [pay_value(Some(&key_m(id)), "native"), ValueClass::ReadOnly] {
                in_ctx(value, json!({"destination": key_m(id)}), |ctx| {
                    assert_eq!(
                        criterion.evaluate_decision(ctx).unwrap(),
                        Decision::Allow,
                        "{id}"
                    );
                });
            }
        }
    }

    #[test]
    #[serial_test::serial]
    fn muxed_entry_matches_only_its_id() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        for (entry, others) in [
            (7, [0, 8, u64::MAX]),
            (0, [1, 7, u64::MAX]),
            (u64::MAX, [0, 7, u64::MAX - 1]),
        ] {
            let criterion = criterion_of(
                &[CounterpartyKind::GAccount],
                &[key_m(entry)],
                UnlistedMode::Deny,
            );
            let mut cases = vec![
                (key_m(entry), RecipientClass::Listed),
                (key_g(), RecipientClass::Unlisted),
            ];
            cases.extend(others.map(|id| (key_m(id), RecipientClass::Unlisted)));
            for (d, class) in cases {
                in_ctx(pay_value(Some(&d), "native"), json!({}), |ctx| {
                    assert_eq!(criterion.recipient_class(ctx).unwrap(), Some(class), "{d}");
                });
            }
        }
    }

    #[test]
    #[serial_test::serial]
    fn issuer_check_is_conjoined_before_mode() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let asset = format!("USD:{}", key_i());
        for mode in [
            UnlistedMode::Deny,
            UnlistedMode::Approval,
            UnlistedMode::Budget(UnlistedBudget::new(
                asset.clone(),
                10,
                20,
                Window::parse("1d").unwrap(),
            )),
        ] {
            let criterion = criterion_of(
                &[CounterpartyKind::GAccount, CounterpartyKind::KnownIssuer],
                &[key_g()],
                mode.clone(),
            );
            for amount in [6, 15] {
                let mut value = pay_value(Some(&key_g()), &asset);
                if let ValueClass::Value(ref mut effects) = value {
                    *effects = ValueEffects::single(ValueLeg {
                        amount: Some(amount),
                        ..effects.legs()[0].clone()
                    });
                }
                in_ctx(value, json!({}), |ctx| {
                    let decision = criterion.evaluate_decision(ctx).unwrap();
                    match mode {
                        UnlistedMode::Deny => {
                            assert_eq!(decision, counterparty_denial("KNOWN_ISSUER", &key_i()))
                        }
                        UnlistedMode::Approval => {
                            assert!(matches!(decision, Decision::RequireApproval(_)))
                        }
                        UnlistedMode::Budget(_) if amount == 6 => {
                            assert_eq!(decision, Decision::Allow)
                        }
                        _ => assert!(matches!(
                            decision,
                            Decision::Deny(DenyReason::UnlistedBudgetExceeded { .. })
                        )),
                    }
                });
            }
        }
    }

    #[test]
    #[serial_test::serial]
    fn denial_names_destination_kind() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        for (kinds, d, tag) in [
            (vec![CounterpartyKind::GAccount], key_c(), "C_ACCOUNT"),
            (vec![CounterpartyKind::CAccount], key_g(), "G_ACCOUNT"),
        ] {
            let criterion = criterion_of(&kinds, &[], UnlistedMode::Deny);
            in_ctx(pay_value(Some(&d), "native"), json!({}), |ctx| {
                assert_eq!(
                    criterion.evaluate_decision(ctx).unwrap(),
                    counterparty_denial(tag, &d)
                );
            });
        }
    }

    #[test]
    #[serial_test::serial]
    fn non_destination_forms_error_without_input() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let inputs = [
            format!("{}", stellar_strkey::PreAuthTx([4; 32])),
            format!("{}", stellar_strkey::HashX([4; 32])),
            format!(
                "{}",
                stellar_strkey::ed25519::SignedPayload::new([4; 32], &[1, 2, 3]).unwrap()
            ),
            format!("{}", stellar_strkey::LiquidityPool([4; 32])),
            format!("{}", stellar_strkey::ClaimableBalance::V0([4; 32])),
            stellar_strkey::ed25519::PrivateKey([4; 32])
                .as_unredacted()
                .to_string()
                .to_string(),
            "WAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA".to_owned(),
            "not-a-strkey".to_owned(),
        ];
        let criterion = criterion_of(
            &[CounterpartyKind::GAccount, CounterpartyKind::CAccount],
            &[],
            UnlistedMode::Approval,
        );
        for d in inputs {
            for (value, field) in [
                (
                    pay_value(Some(&d), "native"),
                    "the destination of a debit leg",
                ),
                (ValueClass::ReadOnly, "'destination'"),
            ] {
                in_ctx(value, json!({"destination": d}), |ctx| {
                    let error = criterion.evaluate_decision(ctx).unwrap_err();
                    assert_eq!(error.wire_code(), "policy.criterion_evaluation_failed");
                    let PolicyError::CriterionEvaluationFailed { detail } = error else {
                        panic!("wrong error")
                    };
                    assert_eq!(
                        detail,
                        format!(
                            "counterparty_allowlist: {field} for tool 'registry_read' is not a G, M, C, or W strkey"
                        )
                    );
                    assert!(!detail.contains(&d));
                });
            }
        }
    }

    #[test]
    #[serial_test::serial]
    fn raw_path_keeps_denials_and_missing_field_errors() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        for mode in every_mode() {
            let criterion = criterion_of(&[CounterpartyKind::GAccount], &[], mode);
            in_ctx(
                ValueClass::ReadOnly,
                json!({"destination": key_g()}),
                |ctx| {
                    assert_eq!(
                        criterion.evaluate_decision(ctx).unwrap(),
                        counterparty_denial("G_ACCOUNT", &key_g())
                    );
                    assert_eq!(criterion.recipient_class(ctx).unwrap(), None);
                },
            );
            for args in [json!({}), json!({"destination": 7})] {
                in_ctx(ValueClass::ReadOnly, args, |ctx| {
                    let PolicyError::CriterionEvaluationFailed { detail } =
                        criterion.evaluate_decision(ctx).unwrap_err()
                    else {
                        panic!("wrong error")
                    };
                    assert_eq!(
                        detail,
                        "counterparty_allowlist: missing or non-string field 'destination' in args for tool 'registry_read'"
                    );
                });
            }
        }
    }

    #[test]
    #[serial_test::serial]
    fn address_order_and_duplicates_run_one_check() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        use CounterpartyKind::{CAccount as C, GAccount as G, KnownIssuer as I};
        for list in [vec![key_g(), key_c()], vec![]] {
            for mode in every_mode() {
                for kinds in [
                    vec![G, C],
                    vec![G, I, C],
                    vec![C, I, G],
                    vec![G, G, C, C],
                    vec![C, G],
                ] {
                    let criterion = criterion_of(&kinds, &list, mode.clone());
                    let legs = [key_g(), key_c(), key_m(7)]
                        .iter()
                        .map(|d| {
                            let ValueClass::Value(effects) = pay_value(Some(d), "native") else {
                                unreachable!()
                            };
                            effects.legs()[0].clone()
                        })
                        .collect();
                    in_ctx(
                        ValueClass::Value(ValueEffects::new(legs)),
                        json!({}),
                        |ctx| {
                            ADDRESS_CHECK_RUNS.with(|runs| runs.set(0));
                            let class = criterion.recipient_class(ctx).unwrap();
                            assert_eq!(ADDRESS_CHECK_RUNS.with(|runs| runs.get()), 3);
                            assert_eq!(
                                class,
                                Some(if list.is_empty() {
                                    RecipientClass::Unlisted
                                } else {
                                    RecipientClass::Listed
                                })
                            );
                            ADDRESS_CHECK_RUNS.with(|runs| runs.set(0));
                            let decision = criterion.evaluate_decision(ctx).unwrap();
                            assert_eq!(ADDRESS_CHECK_RUNS.with(|runs| runs.get()), 3);
                            if !list.is_empty() || matches!(mode, UnlistedMode::Budget(_)) {
                                assert_eq!(decision, Decision::Allow);
                            } else if matches!(mode, UnlistedMode::Approval) {
                                assert!(matches!(decision, Decision::RequireApproval(_)));
                            } else {
                                assert_eq!(decision, counterparty_denial("G_ACCOUNT", &key_g()));
                            }
                        },
                    );
                }
            }
        }
    }

    #[test]
    #[serial_test::serial]
    fn no_address_kind_runs_no_address_check() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        for kinds in [vec![], vec![CounterpartyKind::KnownIssuer]] {
            let criterion = criterion_of(&kinds, &[], UnlistedMode::Deny);
            for d in [key_g(), key_c(), "not-a-strkey".to_owned()] {
                in_ctx(pay_value(Some(&d), "native"), json!({}), |ctx| {
                    ADDRESS_CHECK_RUNS.with(|runs| runs.set(0));
                    assert_eq!(criterion.evaluate_decision(ctx).unwrap(), Decision::Allow);
                    assert_eq!(
                        criterion.recipient_class(ctx).unwrap(),
                        Some(RecipientClass::Listed)
                    );
                    assert_eq!(ADDRESS_CHECK_RUNS.with(|runs| runs.get()), 0);
                });
            }
        }
    }

    #[test]
    #[serial_test::serial]
    fn first_denial_follows_kind_order() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        use CounterpartyKind::{GAccount as G, KnownIssuer as I};
        for (kinds, tag, d) in [
            (vec![I, G], "KNOWN_ISSUER", key_i()),
            (vec![G, I], "G_ACCOUNT", key_g()),
        ] {
            let criterion = criterion_of(&kinds, &[], UnlistedMode::Deny);
            in_ctx(
                pay_value(Some(&key_g()), &format!("USD:{}", key_i())),
                json!({}),
                |ctx| {
                    assert_eq!(
                        criterion.evaluate_decision(ctx).unwrap(),
                        counterparty_denial(tag, &d)
                    );
                },
            );
        }
    }

    #[test]
    #[serial_test::serial]
    fn first_denial_follows_kind_order_under_approval() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        use CounterpartyKind::{GAccount as G, KnownIssuer as I};
        for (kinds, tag, d) in [
            (vec![I, G], "KNOWN_ISSUER", key_i()),
            (vec![G, I], "G_ACCOUNT", key_g()),
        ] {
            let criterion = criterion_of(&kinds, &[], UnlistedMode::Approval);
            in_ctx(
                pay_value(Some(&key_g()), &format!("USD:{}", key_i())),
                json!({}),
                |ctx| {
                    assert!(matches!(
                        criterion.evaluate_decision(ctx).unwrap(),
                        Decision::RequireApproval(_)
                    ));
                    assert_eq!(
                        criterion.evaluate(ctx).unwrap(),
                        Some(DenyReason::CounterpartyDenied {
                            kind: tag.into(),
                            value: d.clone(),
                        })
                    );
                },
            );
        }
    }

    #[test]
    #[serial_test::serial]
    fn listed_entry_of_unselected_kind_is_unlisted() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let criterion = criterion_of(
            &[CounterpartyKind::GAccount],
            &[key_c()],
            UnlistedMode::Deny,
        );
        in_ctx(pay_value(Some(&key_c()), "native"), json!({}), |ctx| {
            assert_eq!(
                criterion.recipient_class(ctx).unwrap(),
                Some(RecipientClass::Unlisted)
            );
            assert_eq!(
                criterion.evaluate_decision(ctx).unwrap(),
                counterparty_denial("C_ACCOUNT", &key_c())
            );
        });
    }

    #[test]
    #[serial_test::serial]
    fn reserved_kinds_refuse_in_every_mode_without_debits() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        for reserved in [
            CounterpartyKind::Sep10Identity,
            CounterpartyKind::OneTimeAddress,
        ] {
            for mode in every_mode() {
                let criterion = criterion_of(
                    &[CounterpartyKind::GAccount, reserved.clone()],
                    &[key_g()],
                    mode,
                );
                for kind in [
                    crate::policy::v1::value::ActionKind::Payment,
                    crate::policy::v1::value::ActionKind::Claim,
                ] {
                    let value = ValueClass::single(ValueLeg {
                        kind,
                        amount: Some(1),
                        asset: Some("native".into()),
                        destination: Some(key_g()),
                    });
                    in_ctx(value, json!({}), |ctx| {
                        assert_eq!(
                            criterion.evaluate_decision(ctx).unwrap(),
                            Decision::Deny(DenyReason::CounterpartyKindUnsupported {
                                kind: reserved.tag().into()
                            })
                        );
                        assert_eq!(
                            criterion.recipient_class(ctx).unwrap(),
                            Some(RecipientClass::Unverifiable)
                        );
                    });
                }
            }
        }
    }

    #[test]
    #[serial_test::serial]
    fn entries_compare_byte_for_byte() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        for entry in [
            format!(" {}", key_g()),
            format!("{} ", key_g()),
            key_g().to_lowercase(),
        ] {
            let criterion =
                criterion_of(&[CounterpartyKind::GAccount], &[entry], UnlistedMode::Deny);
            in_ctx(pay_value(Some(&key_g()), "native"), json!({}), |ctx| {
                assert_eq!(
                    criterion.recipient_class(ctx).unwrap(),
                    Some(RecipientClass::Unlisted)
                );
            });
        }
    }

    #[test]
    #[serial_test::serial]
    fn missing_destination_uses_first_address_tag() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        use CounterpartyKind::{CAccount as C, GAccount as G};
        for (kinds, tag) in [(vec![C, G], "C_ACCOUNT"), (vec![G, C], "G_ACCOUNT")] {
            for mode in every_mode() {
                let criterion = criterion_of(&kinds, &[], mode);
                in_ctx(pay_value(None, "native"), json!({}), |ctx| {
                    assert_eq!(
                        criterion.evaluate_decision(ctx).unwrap(),
                        counterparty_denial(tag, "")
                    );
                    assert_eq!(
                        criterion.recipient_class(ctx).unwrap(),
                        Some(RecipientClass::Unverifiable)
                    );
                });
            }
        }
    }

    #[test]
    #[serial_test::serial]
    fn overlay_accumulates_g_and_c_transfers() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let criterion = criterion_of(
            &[CounterpartyKind::GAccount, CounterpartyKind::CAccount],
            &[],
            every_mode()[2].clone(),
        );
        in_ctx(ValueClass::ReadOnly, json!({}), |ctx| {
            let mut overlay = BundleStateOverlay::default();
            for to in [key_g(), key_c()] {
                criterion.accumulate_overlay(
                    ctx,
                    &InnerOpDescriptor::TokenTransfer {
                        asset: "native".into(),
                        from: key_i(),
                        to,
                        amount: 6,
                    },
                    &mut overlay,
                );
            }
            assert_eq!(
                overlay.get(&StateKey::new("operator", 1, "unlisted:native", 86_400)),
                12
            );
        });
    }

    #[test]
    #[serial_test::serial]
    fn gated_inflow_failure_refuses_in_every_mode() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        for mode in every_mode() {
            let criterion = criterion_of(
                &[CounterpartyKind::GAccount, CounterpartyKind::KnownIssuer],
                &[],
                mode,
            )
            .with_gate_inflows(true);
            let value = ValueClass::Value(ValueEffects::new(vec![
                ValueLeg {
                    kind: crate::policy::v1::value::ActionKind::Payment,
                    amount: Some(1),
                    asset: Some("native".into()),
                    destination: Some(key_g()),
                },
                ValueLeg {
                    kind: crate::policy::v1::value::ActionKind::Claim,
                    amount: Some(1),
                    asset: Some(format!("USD:{}", key_i())),
                    destination: None,
                },
            ]));
            in_ctx(value, json!({}), |ctx| {
                assert_eq!(
                    criterion.evaluate_decision(ctx).unwrap(),
                    counterparty_denial("G_ACCOUNT", &key_g())
                );
                assert_eq!(
                    criterion.recipient_class(ctx).unwrap(),
                    Some(RecipientClass::Unlisted)
                );
            });
        }
    }
    use crate::policy::v1::criteria::state_store::PolicyStateStore;
    use crate::policy::{McpToolRegistration, ToolDescriptor};
    use crate::profile::schema::Profile;

    // Known-valid 56-char G-strkeys (from Stellar codebase fixtures).
    const G_ALLOWED: &str = "GA5ZSEJYB37JRC5AVCIA5MOP4RHTM335X2KGX3IHOJAPP5RE34K4KZVN";
    // Another valid G-strkey not on the allowlist.
    const G_DENIED: &str = "GAQAA5L65LSYH7CQ3VTJ7F3HHLGCL3DSLAR2Y47263D56MNNGHSQSTVY";
    // Valid C-strkey fixtures. C_DENIED uses a non-trivial byte payload to
    // avoid all-constant synthetic shapes while remaining off-allowlist.
    const C_ALLOWED: &str = "CA7QYNF7SOWQ3GLR2BGMZEHXAVIRZA4KVWLTJJFC7MGXUA74P7UJUWDA";
    const C_DENIED_BYTES: [u8; 32] = [
        0x10, 0x23, 0x45, 0x67, 0x89, 0xAB, 0xCD, 0xEF, 0x01, 0x12, 0x23, 0x34, 0x45, 0x56, 0x67,
        0x78, 0x89, 0x9A, 0xAB, 0xBC, 0xCD, 0xDE, 0xEF, 0xF0, 0x0F, 0x1E, 0x2D, 0x3C, 0x4B, 0x5A,
        0x69, 0x78,
    ];

    // A valid USDC issuer G-strkey (matches the mainnet GA5Z... issuer).
    const USDC_ISSUER: &str = "GA5ZSEJYB37JRC5AVCIA5MOP4RHTM335X2KGX3IHOJAPP5RE34K4KZVN";

    /// Constructs a `ToolDescriptor` for `tool_name` with the registration
    /// attributes used by all criterion tests.
    fn make_tool(tool_name: &'static str) -> ToolDescriptor {
        let reg = McpToolRegistration {
            name: tool_name,
            destructive_hint: true,
            read_only_hint: false,
            chain_id_required: true,
            value_kind: crate::policy::ToolValueKind::ReadOnly,
        };
        ToolDescriptor::from_registration(&reg)
    }

    /// Constructs a standard testnet `Profile` for criterion tests.
    fn make_profile() -> Profile {
        Profile::builder_testnet("alice", "acct", "n-svc", "n-acct").build()
    }

    /// Constructs an [`EvalContext`] from caller-owned `tool`, `profile`,
    /// `args`, and `store`.  Lifetimes are tied to the caller's stack so
    /// no heap allocation is leaked.
    fn make_ctx<'a>(
        tool: &'a ToolDescriptor,
        profile: &'a Profile,
        args: &'a serde_json::Value,
        store: &'a PolicyStateStore,
    ) -> EvalContext<'a> {
        EvalContext {
            tool,
            args,
            profile_name: "alice",
            profile,
            // Mirror the dispatch gate: derive the value descriptor the
            // counterparty checks now read through ctx.value for pay/create.
            value: crate::policy::v1::value::derive_value_class(tool.name.as_str(), args),
            account_view: None,
            identity_view: None,
            quorum: None,
            counterparty_cache: None,
            sep10_sessions: None,
            sep45_sessions: None,
            state_store: store,
            bundle: None,
            policy_digest: [0; 32],
            provisional: false,
            now_ms: 1_700_000_000_000,
        }
    }

    #[test]
    #[serial_test::serial]
    fn g_account_in_allowlist_passes() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let tool = make_tool("stellar_pay");
        let profile = make_profile();
        let store = PolicyStateStore::new();
        let criterion = CounterpartyAllowlistCriterion::new(
            vec![CounterpartyKind::GAccount],
            vec![G_ALLOWED.to_owned()],
        );
        let args = json!({ "destination": G_ALLOWED });
        let ctx = make_ctx(&tool, &profile, &args, &store);
        let result = criterion.evaluate(&ctx).unwrap();
        assert!(result.is_none(), "allowed G-account should pass");
    }

    #[test]
    #[serial_test::serial]
    fn g_account_not_in_allowlist_denies() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let tool = make_tool("stellar_pay");
        let profile = make_profile();
        let store = PolicyStateStore::new();
        let criterion = CounterpartyAllowlistCriterion::new(
            vec![CounterpartyKind::GAccount],
            vec![G_ALLOWED.to_owned()],
        );
        let args = json!({ "destination": G_DENIED });
        let ctx = make_ctx(&tool, &profile, &args, &store);
        let result = criterion.evaluate(&ctx).unwrap();
        assert!(
            matches!(result, Some(DenyReason::CounterpartyDenied { kind, .. }) if kind == "G_ACCOUNT"),
            "G-account not on allowlist should be denied"
        );
    }

    #[test]
    #[serial_test::serial]
    fn c_account_in_allowlist_passes() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let tool = make_tool("stellar_pay");
        let profile = make_profile();
        let store = PolicyStateStore::new();
        let criterion = CounterpartyAllowlistCriterion::new(
            vec![CounterpartyKind::CAccount],
            vec![C_ALLOWED.to_owned()],
        );
        let args = json!({ "destination": C_ALLOWED });
        let ctx = make_ctx(&tool, &profile, &args, &store);
        let result = criterion.evaluate(&ctx).unwrap();
        assert!(result.is_none(), "allowed C-account should pass");
    }

    #[test]
    #[serial_test::serial]
    fn c_account_not_in_allowlist_denies() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let tool = make_tool("stellar_pay");
        let profile = make_profile();
        let store = PolicyStateStore::new();
        let c_denied = Contract(C_DENIED_BYTES).to_string();
        let criterion = CounterpartyAllowlistCriterion::new(
            vec![CounterpartyKind::CAccount],
            vec![C_ALLOWED.to_owned()],
        );
        let args = json!({ "destination": c_denied.as_str() });
        let ctx = make_ctx(&tool, &profile, &args, &store);
        let result = criterion.evaluate(&ctx).unwrap();

        assert!(
            matches!(result, Some(DenyReason::CounterpartyDenied { kind, .. }) if kind == "C_ACCOUNT"),
            "C-account not on allowlist should be denied"
        );
    }

    #[test]
    #[serial_test::serial]
    fn known_issuer_in_allowlist_passes() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let tool = make_tool("stellar_pay");
        let profile = make_profile();
        let store = PolicyStateStore::new();
        let criterion = CounterpartyAllowlistCriterion::new(
            vec![CounterpartyKind::KnownIssuer],
            vec![format!("USDC:{USDC_ISSUER}")],
        );
        let args = json!({
            "asset": format!("USDC:{USDC_ISSUER}"),
            "destination": G_ALLOWED
        });
        let ctx = make_ctx(&tool, &profile, &args, &store);
        let result = criterion.evaluate(&ctx).unwrap();
        assert!(result.is_none(), "USDC issuer on allowlist should pass");
    }

    #[test]
    #[serial_test::serial]
    fn known_issuer_bare_g_strkey_allowlist_entry_passes() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let tool = make_tool("stellar_pay");
        let profile = make_profile();
        let store = PolicyStateStore::new();
        let criterion = CounterpartyAllowlistCriterion::new(
            vec![CounterpartyKind::KnownIssuer],
            vec![USDC_ISSUER.to_owned()],
        );
        let args = json!({
            "asset": format!("USDC:{USDC_ISSUER}"),
            "destination": G_ALLOWED
        });
        let ctx = make_ctx(&tool, &profile, &args, &store);
        let result = criterion.evaluate(&ctx).unwrap();

        assert!(
            result.is_none(),
            "bare G-strkey issuer allowlist entry should pass"
        );
    }

    #[test]
    #[serial_test::serial]
    fn known_issuer_not_in_allowlist_denies() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let tool = make_tool("stellar_pay");
        let profile = make_profile();
        let store = PolicyStateStore::new();
        let criterion = CounterpartyAllowlistCriterion::new(
            vec![CounterpartyKind::KnownIssuer],
            vec![format!("USDC:{G_DENIED}")],
        );
        // Use a well-formed G-strkey as the "unlisted" issuer.
        let asset = format!("MYTOKEN:{USDC_ISSUER}");
        let args = json!({ "asset": asset, "destination": G_ALLOWED });
        let ctx = make_ctx(&tool, &profile, &args, &store);
        let result = criterion.evaluate(&ctx).unwrap();
        assert!(
            matches!(result, Some(DenyReason::CounterpartyDenied { kind, .. }) if kind == "KNOWN_ISSUER"),
            "unlisted issuer should be denied"
        );
    }

    #[test]
    #[serial_test::serial]
    fn unsupported_kind_returns_counterparty_kind_unsupported() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let tool = make_tool("stellar_pay");
        let profile = make_profile();
        let store = PolicyStateStore::new();
        let criterion =
            CounterpartyAllowlistCriterion::new(vec![CounterpartyKind::Sep10Identity], vec![]);
        let args = json!({ "destination": G_ALLOWED });
        let ctx = make_ctx(&tool, &profile, &args, &store);
        let result = criterion.evaluate(&ctx).unwrap();
        assert!(
            matches!(result, Some(DenyReason::CounterpartyKindUnsupported { kind }) if kind == "SEP10_IDENTITY"),
            "SEP10_IDENTITY should return CounterpartyKindUnsupported"
        );
    }

    #[test]
    #[serial_test::serial]
    fn invalid_g_strkey_in_args_returns_evaluation_failed() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let tool = make_tool("stellar_pay");
        let profile = make_profile();
        let store = PolicyStateStore::new();
        let criterion = CounterpartyAllowlistCriterion::new(
            vec![CounterpartyKind::GAccount],
            vec![G_ALLOWED.to_owned()],
        );
        let args = json!({ "destination": "not-a-strkey" });
        let ctx = make_ctx(&tool, &profile, &args, &store);
        let result = criterion.evaluate(&ctx);
        assert!(
            matches!(result, Err(PolicyError::CriterionEvaluationFailed { .. })),
            "invalid G-strkey should return CriterionEvaluationFailed"
        );
    }

    #[test]
    #[serial_test::serial]
    fn native_asset_skips_known_issuer_check() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let tool = make_tool("stellar_pay");
        let profile = make_profile();
        let store = PolicyStateStore::new();
        let criterion = CounterpartyAllowlistCriterion::new(
            vec![CounterpartyKind::KnownIssuer],
            vec![], // empty allowlist
        );
        let args = json!({ "asset": "native", "destination": G_ALLOWED });
        let ctx = make_ctx(&tool, &profile, &args, &store);
        let result = criterion.evaluate(&ctx).unwrap();
        assert!(
            result.is_none(),
            "native asset has no issuer to check; should pass"
        );
    }

    #[test]
    #[serial_test::serial]
    fn known_issuer_debit_leg_with_no_asset_denies() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        use crate::policy::v1::value::{ActionKind, ValueClass, ValueEffects, ValueLeg};

        let tool = make_tool("stellar_dex_trade");
        let profile = make_profile();
        let store = PolicyStateStore::new();
        let criterion = CounterpartyAllowlistCriterion::new(
            vec![CounterpartyKind::KnownIssuer],
            vec![format!("USDC:{USDC_ISSUER}")],
        );
        // A debit (outflow) leg whose asset the dispatch site could not resolve
        // must deny fail-closed under a KNOWN_ISSUER rule, not silently pass.
        let args = json!({});
        let leg = ValueLeg {
            kind: ActionKind::Lend,
            amount: Some(1),
            asset: None,
            destination: Some("CAAA".to_owned()),
        };
        let ctx = EvalContext::new(&tool, &args, "alice", &profile, &store, 1_700_000_000_000)
            .with_value(ValueClass::Value(ValueEffects::single(leg)));
        let result = criterion.evaluate(&ctx).unwrap();
        assert!(
            matches!(&result, Some(DenyReason::CounterpartyDenied { kind, .. }) if kind.as_str() == "KNOWN_ISSUER"),
            "a debit leg with no resolvable asset must deny under a KNOWN_ISSUER rule, got {result:?}"
        );
    }

    #[test]
    #[serial_test::serial]
    fn approval_trustline_commit_known_issuer_gates_decoded_inflow() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let tool = make_tool("stellar_trustline_commit");
        let profile = make_profile();
        let store = PolicyStateStore::new();
        let criterion = CounterpartyAllowlistCriterion::new(
            vec![CounterpartyKind::KnownIssuer],
            vec![USDC_ISSUER.to_owned()],
        )
        .with_gate_inflows(true);
        for issuer in [USDC_ISSUER, G_DENIED] {
            let args =
                json!({"asset_code": "USDC", "asset_issuer": issuer, "limit_stroops": "1000000"});
            let value = crate::policy::v1::value::derive_value_class(&tool.name, &args);
            let ctx = EvalContext::new(&tool, &args, "alice", &profile, &store, 1_700_000_000_000)
                .with_value(value);
            let result = criterion.evaluate(&ctx).unwrap();
            if issuer == USDC_ISSUER {
                assert!(
                    result.is_none(),
                    "allowlisted trustline issuer passes: {result:?}"
                );
            } else {
                assert!(
                    matches!(result, Some(DenyReason::CounterpartyDenied { kind, .. }) if kind == "KNOWN_ISSUER")
                );
            }
        }
    }

    // ── gate_inflows tests ───────────────────────────────────────────────────

    /// Constructs an inflow (`LendWithdraw`, non-debit) leg with the given
    /// asset for the `gate_inflows` test matrix.
    fn inflow_leg(asset: Option<&str>) -> crate::policy::v1::value::ValueLeg {
        use crate::policy::v1::value::ActionKind;
        crate::policy::v1::value::ValueLeg {
            kind: ActionKind::LendWithdraw,
            amount: Some(1),
            asset: asset.map(str::to_owned),
            destination: Some("CAAA".to_owned()),
        }
    }

    /// `gate_inflows` defaults to `false`: an inflow leg from an issuer NOT on
    /// the allowlist is allowed — pins today's debit-only scoping unchanged.
    #[test]
    #[serial_test::serial]
    fn gate_inflows_default_false_allows_unknown_issuer_inflow() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        use crate::policy::v1::value::{ValueClass, ValueEffects};

        let tool = make_tool("stellar_dex_trade");
        let profile = make_profile();
        let store = PolicyStateStore::new();
        // Allowlist does NOT include this issuer; with gate_inflows unset
        // (default false) the inflow leg must still pass.
        let criterion = CounterpartyAllowlistCriterion::new(
            vec![CounterpartyKind::KnownIssuer],
            vec![format!("USDC:{G_DENIED}")],
        );
        let args = json!({});
        let leg = inflow_leg(Some(&format!("MYTOKEN:{USDC_ISSUER}")));
        let ctx = EvalContext::new(&tool, &args, "alice", &profile, &store, 1_700_000_000_000)
            .with_value(ValueClass::Value(ValueEffects::single(leg)));
        let result = criterion.evaluate(&ctx).unwrap();
        assert!(
            result.is_none(),
            "gate_inflows=false (default) must not gate an inflow leg, got {result:?}"
        );
    }

    /// `gate_inflows = true`: an inflow leg from an issuer NOT on the
    /// allowlist denies, with a `value` detail distinct from a debit denial.
    #[test]
    #[serial_test::serial]
    fn gate_inflows_true_denies_unknown_issuer_inflow() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        use crate::policy::v1::value::{ValueClass, ValueEffects};

        let tool = make_tool("stellar_dex_trade");
        let profile = make_profile();
        let store = PolicyStateStore::new();
        let criterion = CounterpartyAllowlistCriterion::new(
            vec![CounterpartyKind::KnownIssuer],
            vec![format!("USDC:{G_DENIED}")],
        )
        .with_gate_inflows(true);
        let args = json!({});
        let leg = inflow_leg(Some(&format!("MYTOKEN:{USDC_ISSUER}")));
        let ctx = EvalContext::new(&tool, &args, "alice", &profile, &store, 1_700_000_000_000)
            .with_value(ValueClass::Value(ValueEffects::single(leg)));
        let result = criterion.evaluate(&ctx).unwrap();
        match result {
            Some(DenyReason::CounterpartyDenied {
                ref kind,
                ref value,
            }) => {
                assert_eq!(kind, "KNOWN_ISSUER");
                assert!(
                    value.contains("inflow") && value.contains(USDC_ISSUER),
                    "an inflow denial must carry an inflow-specific detail; got: {value}"
                );
            }
            other => panic!("gate_inflows=true must deny an unlisted-issuer inflow; got {other:?}"),
        }
    }

    /// `gate_inflows = true`: an inflow leg from an ALLOWLISTED issuer passes.
    #[test]
    #[serial_test::serial]
    fn gate_inflows_true_allows_allowlisted_issuer_inflow() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        use crate::policy::v1::value::{ValueClass, ValueEffects};

        let tool = make_tool("stellar_dex_trade");
        let profile = make_profile();
        let store = PolicyStateStore::new();
        let criterion = CounterpartyAllowlistCriterion::new(
            vec![CounterpartyKind::KnownIssuer],
            vec![format!("USDC:{USDC_ISSUER}")],
        )
        .with_gate_inflows(true);
        let args = json!({});
        let leg = inflow_leg(Some(&format!("USDC:{USDC_ISSUER}")));
        let ctx = EvalContext::new(&tool, &args, "alice", &profile, &store, 1_700_000_000_000)
            .with_value(ValueClass::Value(ValueEffects::single(leg)));
        let result = criterion.evaluate(&ctx).unwrap();
        assert!(
            result.is_none(),
            "gate_inflows=true must allow an allowlisted-issuer inflow, got {result:?}"
        );
    }

    /// `gate_inflows = true`: an inflow leg with no resolvable asset denies
    /// fail-closed, the same posture as the existing asset-`None` debit
    /// handling.
    #[test]
    #[serial_test::serial]
    fn gate_inflows_true_asset_none_inflow_denies_fail_closed() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        use crate::policy::v1::value::{ValueClass, ValueEffects};

        let tool = make_tool("stellar_dex_trade");
        let profile = make_profile();
        let store = PolicyStateStore::new();
        let criterion = CounterpartyAllowlistCriterion::new(
            vec![CounterpartyKind::KnownIssuer],
            vec![format!("USDC:{USDC_ISSUER}")],
        )
        .with_gate_inflows(true);
        let args = json!({});
        let leg = inflow_leg(None);
        let ctx = EvalContext::new(&tool, &args, "alice", &profile, &store, 1_700_000_000_000)
            .with_value(ValueClass::Value(ValueEffects::single(leg)));
        let result = criterion.evaluate(&ctx).unwrap();
        match result {
            Some(DenyReason::CounterpartyDenied {
                ref kind,
                ref value,
            }) => {
                assert_eq!(kind, "KNOWN_ISSUER");
                assert!(
                    value.contains("inflow"),
                    "an asset-None inflow denial must carry an inflow-specific detail; \
                     got: {value}"
                );
            }
            other => panic!("gate_inflows=true must deny an asset-None inflow; got {other:?}"),
        }
    }

    /// `gate_inflows = true`: a debit leg's behavior is unchanged — an
    /// unlisted-issuer debit still denies with the plain (non-inflow) `value`
    /// shape, exactly as it does with `gate_inflows` unset.
    #[test]
    #[serial_test::serial]
    fn gate_inflows_true_debit_leg_behavior_unchanged() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        use crate::policy::v1::value::{ActionKind, ValueClass, ValueEffects, ValueLeg};

        let tool = make_tool("stellar_dex_trade");
        let profile = make_profile();
        let store = PolicyStateStore::new();
        let criterion = CounterpartyAllowlistCriterion::new(
            vec![CounterpartyKind::KnownIssuer],
            vec![format!("USDC:{G_DENIED}")],
        )
        .with_gate_inflows(true);
        let args = json!({});
        let leg = ValueLeg {
            kind: ActionKind::Lend,
            amount: Some(1),
            asset: Some(format!("MYTOKEN:{USDC_ISSUER}")),
            destination: Some("CAAA".to_owned()),
        };
        let ctx = EvalContext::new(&tool, &args, "alice", &profile, &store, 1_700_000_000_000)
            .with_value(ValueClass::Value(ValueEffects::single(leg)));
        let result = criterion.evaluate(&ctx).unwrap();
        match result {
            Some(DenyReason::CounterpartyDenied {
                ref kind,
                ref value,
            }) => {
                assert_eq!(kind, "KNOWN_ISSUER");
                assert_eq!(
                    value, USDC_ISSUER,
                    "a debit denial's value must stay the bare issuer, not the inflow phrasing, \
                     even when gate_inflows is true"
                );
            }
            other => panic!("unlisted-issuer debit must still deny; got {other:?}"),
        }
    }

    // ── HOME_DOMAIN tests ─────────────────────────────────────────────────────

    /// A minimal [`crate::policy::v1::AccountIdentityView`] implementation for
    /// HOME_DOMAIN unit tests.  Private to the test module; not part of the
    /// public API.
    struct MockIdentityView {
        /// The value returned by `home_domain()`.  `None` simulates an account
        /// whose `AccountEntry.home_domain` field is empty.
        home_domain: Option<&'static str>,
    }

    impl crate::policy::v1::AccountIdentityView for MockIdentityView {
        fn home_domain(&self) -> Option<String> {
            self.home_domain.map(str::to_owned)
        }

        fn account_id(&self) -> &str {
            "GABC123456789012345678901234567890123456789012345678901234"
        }
    }

    /// Constructs an [`EvalContext`] with a `MockIdentityView` set on
    /// `identity_view` and NO `counterparty_cache` (the attacker shape: a
    /// self-asserted `home_domain` with no independent verification).
    fn make_ctx_with_identity<'a>(
        tool: &'a ToolDescriptor,
        profile: &'a Profile,
        args: &'a serde_json::Value,
        store: &'a PolicyStateStore,
        view: &'a dyn crate::policy::v1::AccountIdentityView,
    ) -> EvalContext<'a> {
        EvalContext {
            tool,
            args,
            profile_name: "alice",
            profile,
            value: crate::policy::v1::value::derive_value_class(tool.name.as_str(), args),
            account_view: None,
            identity_view: Some(view),
            quorum: None,
            counterparty_cache: None,
            sep10_sessions: None,
            sep45_sessions: None,
            state_store: store,
            bundle: None,
            policy_digest: [0; 32],
            provisional: false,
            now_ms: 1_700_000_000_000,
        }
    }

    /// A minimal [`crate::policy::v1::CounterpartyCacheView`] for HOME_DOMAIN
    /// verification tests. `resolved` is `Some((domain, listed_account))` when
    /// exactly one domain is cached as resolved, with exactly one account
    /// listed in that domain's `ACCOUNTS`. `None` simulates a cache with no
    /// bindings at all — distinct from `ctx.counterparty_cache` itself being
    /// `None` (cache not populated vs. cache populated but empty).
    struct MockCacheView {
        resolved: Option<(&'static str, &'static str)>,
    }

    impl crate::policy::v1::CounterpartyCacheView for MockCacheView {
        fn has_resolved(&self, home_domain: &str) -> bool {
            self.resolved.is_some_and(|(d, _)| d == home_domain)
        }

        fn is_account_listed(&self, home_domain: &str, account_id: &str) -> bool {
            self.resolved
                .is_some_and(|(d, a)| d == home_domain && a == account_id)
        }
    }

    /// Constructs an [`EvalContext`] with a `MockIdentityView` on
    /// `identity_view` and a `MockCacheView` on `counterparty_cache`.
    fn make_ctx_with_identity_and_cache<'a>(
        tool: &'a ToolDescriptor,
        profile: &'a Profile,
        args: &'a serde_json::Value,
        store: &'a PolicyStateStore,
        identity: &'a dyn crate::policy::v1::AccountIdentityView,
        cache: &'a dyn crate::policy::v1::CounterpartyCacheView,
    ) -> EvalContext<'a> {
        EvalContext {
            tool,
            args,
            profile_name: "alice",
            profile,
            value: crate::policy::v1::value::derive_value_class(tool.name.as_str(), args),
            account_view: None,
            identity_view: Some(identity),
            quorum: None,
            counterparty_cache: Some(cache),
            sep10_sessions: None,
            sep45_sessions: None,
            state_store: store,
            bundle: None,
            policy_digest: [0; 32],
            provisional: false,
            now_ms: 1_700_000_000_000,
        }
    }

    /// The account_id `MockIdentityView::account_id()` returns; shared by
    /// every HOME_DOMAIN verification test so `MockCacheView::resolved`'s
    /// account half lines up with it.
    const IDENTITY_ACCOUNT_ID: &str = "GABC123456789012345678901234567890123456789012345678901234";

    /// Self-asserted `home_domain` with NO counterparty cache at all (the
    /// attacker shape: any account can set `home_domain` via `SetOptions`
    /// with zero independent verification). Must deny even though the
    /// asserted domain is on the operator's allowlist — matching the domain
    /// on-chain proves nothing without cache verification.
    #[test]
    #[serial_test::serial]
    fn home_domain_self_asserted_only_with_no_cache_denies() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let tool = make_tool("stellar_pay");
        let profile = make_profile();
        let store = PolicyStateStore::new();
        let view = MockIdentityView {
            home_domain: Some("circle.com"),
        };
        let criterion = CounterpartyAllowlistCriterion::new(
            vec![CounterpartyKind::HomeDomain],
            vec!["circle.com".to_owned()],
        );
        let args = json!({ "destination": G_ALLOWED });
        let ctx = make_ctx_with_identity(&tool, &profile, &args, &store, &view);
        let result = criterion.evaluate(&ctx).unwrap();
        match result {
            Some(DenyReason::CounterpartyDenied {
                ref kind,
                ref value,
            }) => {
                assert_eq!(kind, "HOME_DOMAIN");
                assert!(
                    value.contains("not verified") && value.contains("cache not populated"),
                    "a self-asserted-only domain (no cache) must deny as unverified, \
                     not as merely off-allowlist; got value: {value}"
                );
            }
            other => panic!("self-asserted home_domain with no cache must deny; got {other:?}"),
        }
    }

    /// Cache-verified AND allowlisted domain passes: the domain is resolved
    /// in the counterparty cache, the counterparty account is listed in that
    /// domain's `ACCOUNTS`, and the domain is on the operator's allowlist.
    #[test]
    #[serial_test::serial]
    fn home_domain_cache_verified_and_allowlisted_passes() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let tool = make_tool("stellar_pay");
        let profile = make_profile();
        let store = PolicyStateStore::new();
        let identity = MockIdentityView {
            home_domain: Some("circle.com"),
        };
        let cache = MockCacheView {
            resolved: Some(("circle.com", IDENTITY_ACCOUNT_ID)),
        };
        let criterion = CounterpartyAllowlistCriterion::new(
            vec![CounterpartyKind::HomeDomain],
            vec!["circle.com".to_owned()],
        );
        let args = json!({ "destination": G_ALLOWED });
        let ctx =
            make_ctx_with_identity_and_cache(&tool, &profile, &args, &store, &identity, &cache);
        let result = criterion.evaluate(&ctx).unwrap();
        assert!(
            result.is_none(),
            "cache-verified, allowlisted home_domain should pass; got {result:?}"
        );
    }

    /// Cache-verified but NOT allowlisted domain denies, with a deny `value`
    /// distinguishable from an unverified-domain deny (the operator can tell
    /// "verified but not on our allowlist" from "not verified at all").
    #[test]
    #[serial_test::serial]
    fn home_domain_cache_verified_but_not_allowlisted_denies() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let tool = make_tool("stellar_pay");
        let profile = make_profile();
        let store = PolicyStateStore::new();
        let identity = MockIdentityView {
            home_domain: Some("legitimate-but-unlisted.example"),
        };
        let cache = MockCacheView {
            resolved: Some(("legitimate-but-unlisted.example", IDENTITY_ACCOUNT_ID)),
        };
        let criterion = CounterpartyAllowlistCriterion::new(
            vec![CounterpartyKind::HomeDomain],
            vec!["circle.com".to_owned()], // does NOT include the resolved domain
        );
        let args = json!({ "destination": G_ALLOWED });
        let ctx =
            make_ctx_with_identity_and_cache(&tool, &profile, &args, &store, &identity, &cache);
        let result = criterion.evaluate(&ctx).unwrap();
        match result {
            Some(DenyReason::CounterpartyDenied {
                ref kind,
                ref value,
            }) => {
                assert_eq!(kind, "HOME_DOMAIN");
                assert!(
                    !value.contains("not verified"),
                    "a fully-verified-but-unlisted domain must NOT be denied as \
                     unverified; got value: {value}"
                );
                assert_eq!(
                    value, "legitimate-but-unlisted.example",
                    "not-allowlisted deny must echo the verified domain, matching the \
                     pre-existing (non-verification) deny shape"
                );
            }
            other => panic!("verified-but-unlisted domain must deny; got {other:?}"),
        }
    }

    /// Cache absent entirely (`ctx.counterparty_cache = None`) denies as
    /// unverified, distinct from a populated-but-empty/miss cache.
    #[test]
    #[serial_test::serial]
    fn home_domain_cache_absent_denies() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let tool = make_tool("stellar_pay");
        let profile = make_profile();
        let store = PolicyStateStore::new();
        let view = MockIdentityView {
            home_domain: Some("circle.com"),
        };
        let criterion = CounterpartyAllowlistCriterion::new(
            vec![CounterpartyKind::HomeDomain],
            vec!["circle.com".to_owned()],
        );
        let args = json!({ "destination": G_ALLOWED });
        // make_ctx_with_identity sets counterparty_cache = None.
        let ctx = make_ctx_with_identity(&tool, &profile, &args, &store, &view);
        let result = criterion.evaluate(&ctx).unwrap();
        match result {
            Some(DenyReason::CounterpartyDenied {
                ref kind,
                ref value,
            }) => {
                assert_eq!(kind, "HOME_DOMAIN");
                assert!(
                    value.contains("cache not populated"),
                    "absent cache must deny with a cache-not-populated detail; got: {value}"
                );
            }
            other => panic!("absent counterparty_cache must deny; got {other:?}"),
        }
    }

    /// A populated cache with no live entry for the domain denies as
    /// unverified, with a detail that names the missing live entry and the
    /// refresh command for that domain.
    #[test]
    #[serial_test::serial]
    fn home_domain_without_live_cache_entry_denies() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let tool = make_tool("stellar_pay");
        let profile = make_profile();
        let store = PolicyStateStore::new();
        let identity = MockIdentityView {
            home_domain: Some("circle.com"),
        };
        let cache = MockCacheView {
            resolved: Some(("other.example", IDENTITY_ACCOUNT_ID)),
        };
        let criterion = CounterpartyAllowlistCriterion::new(
            vec![CounterpartyKind::HomeDomain],
            vec!["circle.com".to_owned()],
        );
        let args = json!({ "destination": G_ALLOWED });
        let ctx =
            make_ctx_with_identity_and_cache(&tool, &profile, &args, &store, &identity, &cache);
        let result = criterion.evaluate(&ctx).unwrap();
        match result {
            Some(DenyReason::CounterpartyDenied {
                ref kind,
                ref value,
            }) => {
                assert_eq!(kind, "HOME_DOMAIN");
                assert_eq!(
                    value,
                    "circle.com: not verified (no live entry in the counterparty cache; \
                     run `stellar-agent counterparty refresh circle.com`)"
                );
            }
            other => panic!("a domain without a live cache entry must deny; got {other:?}"),
        }
    }

    /// The domain is genuinely resolved in the cache (a REAL, independently
    /// fetched stellar.toml exists at that domain) but the counterparty
    /// account is NOT in that domain's `ACCOUNTS` list. This is the core
    /// anti-spoofing case #49 closes: an attacker account cannot borrow an
    /// already-cached, legitimate operator's `home_domain` string.
    #[test]
    #[serial_test::serial]
    fn home_domain_resolved_but_account_not_listed_denies() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let tool = make_tool("stellar_pay");
        let profile = make_profile();
        let store = PolicyStateStore::new();
        let identity = MockIdentityView {
            home_domain: Some("circle.com"),
        };
        let cache = MockCacheView {
            // circle.com IS resolved, but its ACCOUNTS list names a DIFFERENT
            // account than the one this call's identity_view carries.
            resolved: Some((
                "circle.com",
                "GDIFFERENTACCOUNTNOTLISTEDBYTHISDOMAIN1234567890AB",
            )),
        };
        let criterion = CounterpartyAllowlistCriterion::new(
            vec![CounterpartyKind::HomeDomain],
            vec!["circle.com".to_owned()],
        );
        let args = json!({ "destination": G_ALLOWED });
        let ctx =
            make_ctx_with_identity_and_cache(&tool, &profile, &args, &store, &identity, &cache);
        let result = criterion.evaluate(&ctx).unwrap();
        match result {
            Some(DenyReason::CounterpartyDenied {
                ref kind,
                ref value,
            }) => {
                assert_eq!(kind, "HOME_DOMAIN");
                assert!(
                    value.contains("account not listed"),
                    "a resolved domain whose ACCOUNTS list omits this account must deny \
                     as account-not-listed, not silently pass on domain-resolution alone; \
                     got value: {value}"
                );
            }
            other => panic!("resolved domain with unlisted account must deny; got {other:?}"),
        }
    }

    /// Digit-1 substitution homoglyph: `circ1e.com` (ASCII, digit '1' in place
    /// of lowercase 'l').  This is a valid-ASCII string but it must NOT match
    /// the allowlist entry `"circle.com"` because byte-equality comparison
    /// distinguishes `'1'` (0x31) from `'l'` (0x6C).
    #[test]
    #[serial_test::serial]
    fn home_domain_digit_one_homoglyph_denies() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let tool = make_tool("stellar_pay");
        let profile = make_profile();
        let store = PolicyStateStore::new();
        // Digit '1' in position 4: "circ1e.com" vs allowlist "circle.com".
        // The cache resolves and lists the lookalike domain, so evaluation
        // reaches the allowlist byte-equality comparison itself — the deny
        // must come from byte-inequality, not from an unverified-cache
        // shortcut, or this test would keep passing if the comparison were
        // ever loosened to a fuzzy match.
        let view = MockIdentityView {
            home_domain: Some("circ1e.com"),
        };
        let cache = MockCacheView {
            resolved: Some(("circ1e.com", IDENTITY_ACCOUNT_ID)),
        };
        let criterion = CounterpartyAllowlistCriterion::new(
            vec![CounterpartyKind::HomeDomain],
            vec!["circle.com".to_owned()],
        );
        let args = json!({ "destination": G_ALLOWED });
        let ctx = make_ctx_with_identity_and_cache(&tool, &profile, &args, &store, &view, &cache);
        let result = criterion.evaluate(&ctx).unwrap();
        match result {
            Some(DenyReason::CounterpartyDenied {
                ref kind,
                ref value,
            }) => {
                assert_eq!(kind, "HOME_DOMAIN");
                assert_eq!(
                    value, "circ1e.com",
                    "the deny must come from allowlist byte-inequality (bare \
                     domain value), not a cache-verification shortcut"
                );
            }
            other => panic!("digit-1 homoglyph 'circ1e.com' must be denied; got {other:?}"),
        }
    }

    /// Cyrillic homoglyph: the resolved `home_domain` contains non-ASCII bytes
    /// (Cyrillic 'с' U+0441, encoded as 0xD1 0x81 in UTF-8).  Strict-ASCII
    /// enforcement converts this to a `CounterpartyDenied` outcome with a
    /// REDACTED value.
    #[test]
    #[serial_test::serial]
    fn home_domain_cyrillic_non_ascii_denies_with_redacted_value() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let tool = make_tool("stellar_pay");
        let profile = make_profile();
        let store = PolicyStateStore::new();
        // Cyrillic 'с' (U+0441) at the start: "сircle.com" — visually similar
        // to "circle.com" but encoded as two non-ASCII UTF-8 bytes.
        let view = MockIdentityView {
            home_domain: Some("\u{0441}ircle.com"),
        };
        let criterion = CounterpartyAllowlistCriterion::new(
            vec![CounterpartyKind::HomeDomain],
            vec!["circle.com".to_owned()],
        );
        let args = json!({ "destination": G_ALLOWED });
        let ctx = make_ctx_with_identity(&tool, &profile, &args, &store, &view);
        let result = criterion.evaluate(&ctx).unwrap();
        // Non-ASCII bytes → CounterpartyDenied with value redacted.
        match result {
            Some(DenyReason::CounterpartyDenied {
                ref kind,
                ref value,
            }) => {
                assert_eq!(kind, "HOME_DOMAIN");
                assert_eq!(
                    value, "<non-ascii-redacted>",
                    "Cyrillic home_domain must produce redacted value, not the raw bytes"
                );
            }
            other => panic!("expected CounterpartyDenied, got {other:?}"),
        }
    }

    /// On-chain home_domain with mixed case must match a lowercase-normalised
    /// allowlist entry (RFC 4343 DNS case-insensitivity).
    #[test]
    #[serial_test::serial]
    fn home_domain_mixed_case_matches_lowercase_allowlist_entry() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let tool = make_tool("stellar_pay");
        let profile = make_profile();
        let store = PolicyStateStore::new();
        // On-chain AccountEntry.home_domain = "Circle.com" (mixed case).
        // Allowlist entry = "circle.com" (lowercase, as required by loader).
        // The cache is keyed by the LOWERCASED form, matching what the
        // criterion queries after ASCII-lowercase normalisation.
        let identity = MockIdentityView {
            home_domain: Some("Circle.com"),
        };
        let cache = MockCacheView {
            resolved: Some(("circle.com", IDENTITY_ACCOUNT_ID)),
        };
        let criterion = CounterpartyAllowlistCriterion::new(
            vec![CounterpartyKind::HomeDomain],
            vec!["circle.com".to_owned()],
        );
        let args = json!({ "destination": G_ALLOWED });
        let ctx =
            make_ctx_with_identity_and_cache(&tool, &profile, &args, &store, &identity, &cache);
        let result = criterion.evaluate(&ctx).unwrap();
        assert!(
            result.is_none(),
            "mixed-case on-chain home_domain should match lowercase allowlist entry; got {result:?}"
        );
    }

    /// When the destination account has no published `home_domain` (the
    /// `AccountEntry.home_domain` field is empty), the criterion must deny.
    /// An account with no home domain cannot be matched against an allowlist of
    /// trusted operators.
    #[test]
    #[serial_test::serial]
    fn home_domain_none_denies() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let tool = make_tool("stellar_pay");
        let profile = make_profile();
        let store = PolicyStateStore::new();
        let view = MockIdentityView { home_domain: None };
        let criterion = CounterpartyAllowlistCriterion::new(
            vec![CounterpartyKind::HomeDomain],
            vec!["circle.com".to_owned()],
        );
        let args = json!({ "destination": G_ALLOWED });
        let ctx = make_ctx_with_identity(&tool, &profile, &args, &store, &view);
        let result = criterion.evaluate(&ctx).unwrap();
        assert!(
            matches!(
                result,
                Some(DenyReason::CounterpartyDenied { ref kind, .. }) if kind == "HOME_DOMAIN"
            ),
            "None home_domain must be denied; got {result:?}"
        );
    }

    /// When `identity_view` is `None` (no view plumbed by the dispatch layer),
    /// the HOME_DOMAIN criterion must deny, because the domain cannot be
    /// resolved.  `account_view` alone is not sufficient to unlock HOME_DOMAIN
    /// matching; `identity_view` must be set.
    #[test]
    #[serial_test::serial]
    fn home_domain_no_identity_view_denies() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let tool = make_tool("stellar_pay");
        let profile = make_profile();
        let store = PolicyStateStore::new();
        let criterion = CounterpartyAllowlistCriterion::new(
            vec![CounterpartyKind::HomeDomain],
            vec!["circle.com".to_owned()],
        );
        let args = json!({ "destination": G_ALLOWED });
        // No identity_view — use the plain make_ctx helper which sets it to None.
        let ctx = make_ctx(&tool, &profile, &args, &store);
        let result = criterion.evaluate(&ctx).unwrap();
        assert!(
            matches!(
                result,
                Some(DenyReason::CounterpartyDenied { ref kind, .. }) if kind == "HOME_DOMAIN"
            ),
            "missing identity_view must produce CounterpartyDenied; got {result:?}"
        );
    }

    /// Mixed-kinds criterion: both `G_ACCOUNT` and `HOME_DOMAIN` are enabled.
    /// Verifies that both checks fire in order and that the first denial wins.
    #[test]
    #[serial_test::serial]
    fn mixed_kinds_g_account_and_home_domain_both_checked() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let tool = make_tool("stellar_pay");
        let profile = make_profile();
        let store = PolicyStateStore::new();

        // G_ACCOUNT matches but HOME_DOMAIN does not.
        let view = MockIdentityView {
            home_domain: Some("evil.com"),
        };
        let criterion = CounterpartyAllowlistCriterion::new(
            vec![CounterpartyKind::GAccount, CounterpartyKind::HomeDomain],
            vec![G_ALLOWED.to_owned(), "circle.com".to_owned()],
        );
        let args = json!({ "destination": G_ALLOWED });
        let ctx = make_ctx_with_identity(&tool, &profile, &args, &store, &view);
        let result = criterion.evaluate(&ctx).unwrap();
        // G_ACCOUNT passes (G_ALLOWED is on the allowlist), then HOME_DOMAIN
        // fires and denies because "evil.com" is not "circle.com".
        assert!(
            matches!(
                result,
                Some(DenyReason::CounterpartyDenied { ref kind, .. }) if kind == "HOME_DOMAIN"
            ),
            "HOME_DOMAIN check must fire and deny when G_ACCOUNT passes; got {result:?}"
        );
    }

    /// Mixed-kinds: G_ACCOUNT denies first — HOME_DOMAIN check is never reached.
    #[test]
    #[serial_test::serial]
    fn mixed_kinds_g_account_denies_before_home_domain() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let tool = make_tool("stellar_pay");
        let profile = make_profile();
        let store = PolicyStateStore::new();
        let view = MockIdentityView {
            home_domain: Some("circle.com"),
        };
        let criterion = CounterpartyAllowlistCriterion::new(
            vec![CounterpartyKind::GAccount, CounterpartyKind::HomeDomain],
            vec![G_ALLOWED.to_owned(), "circle.com".to_owned()],
        );
        // G_DENIED is NOT on the allowlist.
        let args = json!({ "destination": G_DENIED });
        let ctx = make_ctx_with_identity(&tool, &profile, &args, &store, &view);
        let result = criterion.evaluate(&ctx).unwrap();
        // G_ACCOUNT fires first and denies.
        assert!(
            matches!(
                result,
                Some(DenyReason::CounterpartyDenied { ref kind, .. }) if kind == "G_ACCOUNT"
            ),
            "G_ACCOUNT denial must short-circuit before HOME_DOMAIN; got {result:?}"
        );
    }

    // ── Fail-closed value-descriptor matrix ─────────────────────────────────

    /// Constructs a `ToolDescriptor` with an explicit `value_kind` (rather
    /// than the fixed `ReadOnly` of [`make_tool`]).
    fn make_tool_with_kind(
        tool_name: &'static str,
        value_kind: crate::policy::ToolValueKind,
    ) -> ToolDescriptor {
        let reg = McpToolRegistration {
            name: tool_name,
            destructive_hint: true,
            read_only_hint: false,
            chain_id_required: true,
            value_kind,
        };
        ToolDescriptor::from_registration(&reg)
    }

    /// A `MovesValue` tool the descriptor derivation has not classified
    /// (`derive_value_class` falls through to `ReadOnly` for any name outside
    /// its match arms) must deny fail-closed rather than passing silently.
    #[test]
    #[serial_test::serial]
    fn moves_value_tool_with_unpopulated_effects_denies_unsizable() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let tool = make_tool_with_kind(
            "stellar_dex_trade",
            crate::policy::ToolValueKind::MovesValue,
        );
        let profile = make_profile();
        let store = PolicyStateStore::new();
        let criterion = CounterpartyAllowlistCriterion::new(
            vec![CounterpartyKind::GAccount],
            vec![G_ALLOWED.to_owned()],
        );
        let args = json!({});
        let ctx = make_ctx(&tool, &profile, &args, &store);
        let result = criterion.evaluate(&ctx);
        assert!(
            matches!(result, Ok(Some(DenyReason::UnsizableValueEffect { .. }))),
            "a MovesValue tool with no resolved effects must deny fail-closed, got {result:?}"
        );
    }

    /// An opaque-signing call on the single-tx path must deny fail-closed.
    #[test]
    #[serial_test::serial]
    fn opaque_sign_call_denies_unsizable_on_single_tx() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let tool = make_tool("stellar_sep43_sign_transaction");
        let profile = make_profile();
        let store = PolicyStateStore::new();
        let criterion = CounterpartyAllowlistCriterion::new(
            vec![CounterpartyKind::GAccount],
            vec![G_ALLOWED.to_owned()],
        );
        let args = json!({});
        let ctx = make_ctx(&tool, &profile, &args, &store);
        let result = criterion.evaluate(&ctx);
        assert!(
            matches!(result, Ok(Some(DenyReason::UnsizableValueEffect { .. }))),
            "an opaque-signing call must deny fail-closed on the single-tx path, got {result:?}"
        );
    }

    /// A resolved `Value` effect is checked per-leg: the sole leg of a
    /// single-leg pay/create call is checked identically to the raw-args
    /// path (byte-identical outcome for the existing pay tests above).
    #[test]
    #[serial_test::serial]
    fn g_account_over_effects_single_leg_matches_raw_args_outcome() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let tool = make_tool("stellar_pay");
        let profile = make_profile();
        let store = PolicyStateStore::new();
        let criterion = CounterpartyAllowlistCriterion::new(
            vec![CounterpartyKind::GAccount],
            vec![G_ALLOWED.to_owned()],
        );
        let args =
            json!({ "destination": G_DENIED, "amount_stroops": "100000000", "asset": "native" });
        let ctx = make_ctx(&tool, &profile, &args, &store);
        let result = criterion.evaluate(&ctx).unwrap();
        assert!(
            matches!(result, Some(DenyReason::CounterpartyDenied { ref kind, .. }) if kind == "G_ACCOUNT"),
            "a pay call's sole leg must be checked identically to the raw-args path, \
             got {result:?}"
        );
    }

    /// A debit leg with no resolvable destination denies
    /// (`CounterpartyDenied`) rather than erroring: a counterparty-bearing
    /// action with no resolvable counterparty cannot satisfy an allowlist.
    #[test]
    #[serial_test::serial]
    fn g_account_over_effects_missing_destination_denies() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        use crate::policy::v1::value::{ActionKind, ValueClass, ValueEffects, ValueLeg};

        let tool = make_tool("stellar_multicall");
        let profile = make_profile();
        let store = PolicyStateStore::new();
        let criterion = CounterpartyAllowlistCriterion::new(
            vec![CounterpartyKind::GAccount],
            vec![G_ALLOWED.to_owned()],
        );
        let leg = ValueLeg {
            kind: ActionKind::Payment,
            amount: Some(100),
            asset: Some("native".to_owned()),
            destination: None,
        };
        let args = json!({});
        let ctx = EvalContext::new(&tool, &args, "alice", &profile, &store, 1_700_000_000_000)
            .with_value(ValueClass::Value(ValueEffects::single(leg)));
        let result = criterion.evaluate(&ctx).unwrap();
        assert!(
            matches!(result, Some(DenyReason::CounterpartyDenied { ref kind, .. }) if kind == "G_ACCOUNT"),
            "a debit leg with no destination must deny, not error: {result:?}"
        );
    }
}
