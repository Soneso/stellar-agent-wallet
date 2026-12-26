//! Per-criterion evaluators for `PolicyEngineV1`.
//!
//! Each criterion implements [`Criterion`]. Its rule evaluation returns
//! [`Decision::Allow`] on pass, [`Decision::Deny`] on failure, or
//! [`Decision::RequireApproval`] on escalation. Evaluator errors fail closed.
//!
//! # Criterion inventory
//!
//! | Module | Struct | Kind tag |
//! |---|---|---|
//! | `asset_allowlist` | `AssetAllowlistCriterion` | `"asset_allowlist"` |
//! | `per_tx_cap` | `PerTxCapCriterion` | `"per_tx_cap"` |
//! | `approval_above` | `ApprovalAboveCriterion` | `"approval_above"` |
//! | `per_period_cap` | `PerPeriodCapCriterion` | `"per_period_cap"` |
//! | `rate_limit` | `RateLimitCriterion` | `"rate_limit"` |
//! | `counterparty_allowlist` | `CounterpartyAllowlistCriterion` | `"counterparty_allowlist"` |
//! | `minimum_reserve` | `MinimumReserveCriterion` | `"minimum_reserve"` |
//! | `inner_invocation_count_cap` | `InnerInvocationCountCapCriterion` | `"inner_invocation_count_cap"` |
//! | `bundle_aggregate_cap` | `BundleAggregateCapCriterion` | `"bundle_aggregate_cap"` |
//! | `restrict_bundle_to_recognised_kinds` | `RestrictBundleToRecognisedKindsCriterion` | `"restrict_bundle_to_recognised_kinds"` |
//! | `bundle_per_period_cap` | `BundlePerPeriodCapCriterion` | `"bundle_per_period_cap"` |
//! | `bundle_per_tx_cap` | `BundlePerTxCapCriterion` | `"bundle_per_tx_cap"` |
//! | `bundle_rate_limit` | `BundleRateLimitCriterion` | `"bundle_rate_limit"` |
//! | `quorum_satisfied` | `QuorumSatisfiedCriterion` | `"quorum_satisfied"` |
//! | `home_domain_resolved` | `HomeDomainResolvedCriterion` | `"home_domain_resolved"` |
//! | `sep10_session_active` | `Sep10SessionActiveCriterion` | `"sep10_session_active"` |
//! | `sep45_session_active` | `Sep45SessionActiveCriterion` | `"sep45_session_active"` |
//! | `total_budget` | `TotalBudgetCriterion` | `"total_budget"` |
//! | `balance_floor` | `BalanceFloorCriterion` | `"balance_floor"` |
//! | `memo_binding` | `MemoBindingCriterion` | `"memo_binding"` |

use crate::policy::v1::EvalContext;
use crate::policy::v1::bundle::{BundleStateOverlay, InnerOpDescriptor};
use crate::policy::{Decision, DenyReason, PolicyError};

pub(super) mod amount_extract;
pub mod approval_above;
/// Restricts every valued leg to pinned asset identities.
pub mod asset_allowlist;
pub mod balance_floor;
pub mod bundle_aggregate_cap;
pub mod bundle_per_period_cap;
pub mod bundle_per_tx_cap;
pub mod bundle_rate_limit;
pub mod counterparty_allowlist;
pub mod descriptor;
pub mod home_domain_resolved;
pub mod inner_invocation_count_cap;
pub mod memo_binding;
pub mod minimum_reserve;
pub mod per_period_cap;
pub mod per_tx_cap;
pub mod quorum_satisfied;
pub mod rate_limit;
pub mod restrict_bundle_to_recognised_kinds;
pub mod sep10_session_active;
pub mod sep45_session_active;
pub mod state_store;
pub mod total_budget;

pub use approval_above::ApprovalAboveCriterion;
pub use balance_floor::BalanceFloorCriterion;
pub use bundle_aggregate_cap::BundleAggregateCapCriterion;
pub use bundle_per_period_cap::BundlePerPeriodCapCriterion;
pub use bundle_per_tx_cap::BundlePerTxCapCriterion;
pub use bundle_rate_limit::BundleRateLimitCriterion;
pub use counterparty_allowlist::CounterpartyAllowlistCriterion;
pub use home_domain_resolved::HomeDomainResolvedCriterion;
pub use inner_invocation_count_cap::InnerInvocationCountCapCriterion;
pub use memo_binding::MemoBindingCriterion;
pub use minimum_reserve::MinimumReserveCriterion;
pub use per_period_cap::PerPeriodCapCriterion;
pub use per_tx_cap::PerTxCapCriterion;
pub use quorum_satisfied::QuorumSatisfiedCriterion;
pub use rate_limit::RateLimitCriterion;
pub use restrict_bundle_to_recognised_kinds::RestrictBundleToRecognisedKindsCriterion;
pub use sep10_session_active::Sep10SessionActiveCriterion;
pub use sep45_session_active::Sep45SessionActiveCriterion;
pub use state_store::{PolicyStateStore, WindowEntry, WindowLimit};
pub use total_budget::TotalBudgetCriterion;

/// A single policy criterion evaluated against an [`EvalContext`].
///
/// Implement this trait for each supported criterion kind.  The engine calls
/// [`Criterion::evaluate_decision`] for every criterion in a matching rule,
/// in declaration order. A denial stops evaluation. An escalation requires
/// approval for an `Allow` rule only when no criterion denies.
///
/// Type inspection lets the loader validate related bounds on parsed criteria.
/// Implementations MUST be `Send + Sync` because the engine holds criteria
/// behind `Box<dyn Criterion>` inside an `Arc<PolicyEngineV1>`.
///
/// # Examples
///
/// ```
/// use stellar_agent_core::policy::v1::criteria::Criterion;
/// use stellar_agent_core::policy::v1::EvalContext;
/// use stellar_agent_core::policy::{DenyReason, PolicyError};
///
/// /// A criterion that always passes.
/// #[derive(Debug)]
/// struct AlwaysPass;
///
/// impl Criterion for AlwaysPass {
///     fn kind(&self) -> &'static str { "always_pass" }
///
///     fn evaluate(&self, _ctx: &EvalContext<'_>) -> Result<Option<DenyReason>, PolicyError> {
///         Ok(None)
///     }
/// }
///
/// // Trait object usage:
/// let c: Box<dyn Criterion> = Box::new(AlwaysPass);
/// assert_eq!(c.kind(), "always_pass");
/// ```
///
pub trait Criterion: Send + Sync + std::fmt::Debug + std::any::Any {
    /// Returns the snake_case kind tag (e.g. `"per_tx_cap"`).
    ///
    /// Used by the loader to map TOML criterion entries to the correct concrete
    /// type.
    fn kind(&self) -> &'static str;

    /// Returns whether this criterion holds windowed accounting state.
    fn windowed(&self) -> bool {
        false
    }

    /// Checks the criterion using the deny-only interface.
    ///
    /// An unmet threshold fails closed here. Rule evaluation uses
    /// [`Self::evaluate_decision`] to distinguish escalation from denial.
    ///
    /// # Returns
    ///
    /// - `Ok(None)`: criterion passes; continue to the next criterion.
    /// - `Ok(Some(reason))`: criterion failed; deny with the given reason.
    /// - `Err(e)`: evaluator error; propagated as [`PolicyError`].
    ///
    /// # Errors
    ///
    /// Propagates the [`PolicyError`] returned by the criterion, including
    /// [`PolicyError::CriterionEvaluationFailed`],
    /// [`PolicyError::AccountingInvalid`], and
    /// [`PolicyError::AccountingOverflow`].
    fn evaluate(&self, ctx: &EvalContext<'_>) -> Result<Option<DenyReason>, PolicyError>;

    /// Sizes one accounting entry without changing the state store.
    ///
    /// # Errors
    /// Returns an evaluation error when the entry cannot be sized.
    fn size(
        &self,
        _ctx: &EvalContext<'_>,
        _now_ms: u64,
    ) -> Result<Option<WindowEntry>, PolicyError> {
        Ok(None)
    }

    /// Evaluates this criterion's pass, denial, or approval escalation.
    ///
    /// `Allow` passes the criterion. `RequireApproval` escalates the rule only
    /// if the rule allows and every other criterion passes or escalates. `Deny` takes precedence.
    /// The default maps the deny-only check to `Allow` or `Deny`.
    ///
    /// # Errors
    ///
    /// Propagates errors from [`Self::evaluate`].
    fn evaluate_decision(&self, ctx: &EvalContext<'_>) -> Result<Decision, PolicyError> {
        Ok(match self.evaluate(ctx)? {
            None => Decision::Allow,
            Some(reason) => Decision::Deny(reason),
        })
    }

    /// Whether this criterion fires at bundle-level (after all inner
    /// evaluations complete, with the full inners slice and populated overlay
    /// available) rather than once per inner.
    ///
    /// Default `false`: most criteria are per-inner only.
    ///
    /// Bundle-level criteria (`inner_invocation_count_cap`,
    /// `bundle_aggregate_cap`, `restrict_bundle_to_recognised_kinds`, and
    /// the `bundle_*` variants) override to `true`. These criteria inspect
    /// the full bundle and run once per bundle; they do NOT participate in
    /// per-inner evaluation (their `evaluate` impl already short-circuits when
    /// `ctx.bundle` is `None`).
    ///
    /// A criterion that returns `true` here is SKIPPED at per-inner evaluation
    /// entirely.  Implementations must ensure their `evaluate` is well-defined
    /// when called at bundle level (the short-circuit on `ctx.bundle.is_none()`
    /// is the standard approach for criteria that are purely bundle-scoped).
    ///
    /// # Security note
    ///
    /// Implementations MUST NOT return `true` here unless `evaluate` is
    /// genuinely bundle-scoped: a criterion that returns `true` is never called
    /// at per-inner evaluation, which means per-inner state (e.g. per-inner
    /// amount caps) is never enforced for that criterion. A windowed per-inner
    /// criterion (see [`Self::windowed`]) MUST keep the default `false`.
    fn is_bundle_level(&self) -> bool {
        false
    }

    /// Whether this criterion records each inner transfer of a confirmed
    /// bundle as a call of its own.
    ///
    /// [`crate::policy::v1::PolicyEngineV1::record_confirmed_bundle`] gives
    /// such a criterion one context per inner, valued and classified as
    /// [`crate::policy::v1::PolicyEngineV1::evaluate_bundle`] evaluated it, and
    /// fails when an inner cannot be sized. The bundle evaluation therefore
    /// refuses an unrecognized inner under a rule carrying such a criterion
    /// before it evaluates any inner.
    ///
    /// Default `false`.
    fn records_bundle_inners(&self) -> bool {
        false
    }

    /// Accumulates this criterion's per-inner state into the bundle overlay.
    ///
    /// Called by [`crate::policy::v1::PolicyEngineV1::evaluate_bundle`] after
    /// per-inner [`Self::evaluate_decision`] produces no denial (whether
    /// `Allow` or `RequireApproval`). The criterion derives its own state key
    /// and amount to accumulate, matching the read key used in
    /// [`Self::evaluate`].
    ///
    /// # Design
    ///
    /// Each criterion derives its own state key and amount to accumulate,
    /// ensuring that the write key in `accumulate_overlay` matches the read key
    /// used in `evaluate`.  This prevents the engine from having to know the
    /// key shape of each criterion.
    ///
    /// # Default implementation
    ///
    /// No-op.  Stateless criteria and bundle-level criteria (which inspect the
    /// full bundle rather than accumulating per-inner) need not override this.
    /// Every windowed criterion (see [`Self::windowed`]) that is not
    /// bundle-level overrides this method.
    ///
    /// # Security note
    ///
    /// Implementations MUST derive the state key in `accumulate_overlay`
    /// identically to the state key derived in `evaluate`.  Cross-criterion key
    /// pollution is the implementer's responsibility to avoid.
    fn accumulate_overlay(
        &self,
        _ctx: &EvalContext<'_>,
        _inner: &InnerOpDescriptor,
        _overlay: &mut BundleStateOverlay,
    ) {
        // Default: no-op.
    }

    /// Records this criterion's contribution to persisted window state after a
    /// CONFIRMED submit.
    ///
    /// Called by [`crate::policy::v1::PolicyEngineV1::record_confirmed`] (single-tx
    /// path) and [`crate::policy::v1::PolicyEngineV1::record_confirmed_bundle`]
    /// (multicall path) for every criterion of the rule that governed the
    /// decision, mirroring the SAME rule/criteria resolution `evaluate_inner`
    /// used, so recording only touches criteria that actually governed the call.
    ///
    /// Implementations append into `ctx.state_store` via the SAME [`state_store::StateKey`]
    /// derivation their `evaluate` uses (the read-key/write-key identity
    /// invariant, same discipline as [`Self::accumulate_overlay`]), and return
    /// every [`state_store::WindowEntry`] appended so the caller can persist
    /// the identical entries to the on-disk store.
    ///
    /// Each entry carries the [`state_store::WindowLimit`] this criterion
    /// compared the call against, built from the same fields its `evaluate`
    /// reads, so the durable reservation write re-applies that comparison
    /// under its own lock.
    ///
    /// Default: no-op. Every windowed criterion (see [`Self::windowed`])
    /// overrides this method.
    ///
    /// # Errors
    ///
    /// Returns [`PolicyError::CriterionEvaluationFailed`] on a state-store
    /// error (e.g. clock-skew or lock-poisoning) or a clock read failure.
    fn record_confirmed(
        &self,
        _ctx: &EvalContext<'_>,
    ) -> Result<Vec<state_store::WindowEntry>, PolicyError> {
        Ok(Vec::new())
    }

    /// The amount limits this criterion configures, from its signed fields.
    ///
    /// Default: none. `per_tx_cap`, `per_period_cap`, `total_budget`, and the
    /// `budget` mode of `counterparty_allowlist` override this.
    fn descriptors(&self) -> Vec<descriptor::BucketDescriptor> {
        Vec::new()
    }
}

/// Appends an optional sized window entry to `ctx.state_store`, returning it
/// as a one-element vector when present.
pub(super) fn append_window_entry(
    ctx: &EvalContext<'_>,
    entry: Option<state_store::WindowEntry>,
    criterion: &str,
) -> Result<Vec<state_store::WindowEntry>, PolicyError> {
    if let Some(entry) = &entry {
        ctx.state_store
            .append(entry.key(), entry.timestamp_ms(), entry.amount())
            .map_err(|error| PolicyError::CriterionEvaluationFailed {
                detail: format!("{criterion}: record_confirmed state store error: {error}"),
            })?;
    }
    Ok(entry.into_iter().collect())
}

/// Adds the `amount` of one debit leg to `sum`, or returns `Ok(None)` when the
/// sum overflows, which each criterion refuses in its own way.
///
/// # Errors
///
/// Returns [`PolicyError::AccountingInvalid`] for a negative amount, which
/// would make room for another debit under a cap.
pub(super) fn add_debit(sum: i128, amount: i128) -> Result<Option<i128>, PolicyError> {
    if amount < 0 {
        return Err(PolicyError::AccountingInvalid);
    }
    Ok(sum.checked_add(amount))
}

/// Sums matching debit legs of `ctx.value` for `asset` without mutating state.
///
/// Returns `Ok(None)` when `ctx.value` has no effects or no debit leg matches
/// `asset` with a resolved amount.
///
/// # Errors
///
/// Returns [`PolicyError::CriterionEvaluationFailed`] when the sum overflows
/// and [`PolicyError::AccountingInvalid`] for a negative matching debit.
pub(super) fn size_matching_debit(
    ctx: &EvalContext<'_>,
    asset: &str,
    criterion: &str,
) -> Result<Option<i128>, PolicyError> {
    let crate::policy::v1::value::ValueClass::Value(effects) = &ctx.value else {
        return Ok(None);
    };
    let mut sum: i128 = 0;
    let mut matched = false;
    for leg in effects.legs() {
        if !leg.kind.carries_debit() {
            continue;
        }
        let Some(leg_asset) = leg.asset.as_deref() else {
            continue;
        };
        if !crate::policy::v1::asset_equivalence::assets_equivalent(
            leg_asset,
            asset,
            &ctx.profile.network_passphrase,
        ) {
            continue;
        }
        let Some(amount) = leg.amount else {
            continue;
        };
        matched = true;
        sum = add_debit(sum, amount)?.ok_or_else(|| PolicyError::CriterionEvaluationFailed {
            detail: format!("{criterion}: sum overflows"),
        })?;
    }
    Ok(matched.then_some(sum))
}

/// Returns the transfer amount when `inner` is a `TokenTransfer` whose asset
/// matches `configured_asset` under `ctx.profile.network_passphrase`.
pub(super) fn matching_inner_transfer_amount(
    ctx: &EvalContext<'_>,
    inner: &InnerOpDescriptor,
    configured_asset: &str,
) -> Option<i128> {
    let InnerOpDescriptor::TokenTransfer { asset, amount, .. } = inner else {
        return None;
    };
    crate::policy::v1::asset_equivalence::assets_equivalent(
        asset,
        configured_asset,
        &ctx.profile.network_passphrase,
    )
    .then_some(*amount)
}

#[cfg(test)]
pub(super) mod test_fixtures {
    use crate::policy::v1::EvalContext;
    use crate::policy::v1::bundle::{BundleView, InnerOpDescriptor};
    use crate::policy::v1::criteria::state_store::PolicyStateStore;
    use crate::policy::v1::value::{
        ActionKind, ValueClass, ValueEffects, ValueLeg, derive_value_class,
    };
    use crate::policy::{McpToolRegistration, ToolDescriptor, ToolValueKind};
    use crate::profile::schema::Profile;

    pub(super) const TEST_NOW_MS: u64 = 1_700_000_000_000;
    pub(super) const USDC_ASSET: &str =
        "USDC:GA5ZSEJYB37JRC5AVCIA5MOP4RHTM335X2KGX3IHOJAPP5RE34K4KZVN";
    pub(super) const ADDR_FROM: &str = "GAQAA5L65LSYH7CQ3VTJ7F3HHLGCL3DSLAR2Y47263D56MNNGHSQSTVY";
    pub(super) const ADDR_TO: &str = "GBPXXOA5N4JYPESHAADMQKBPWZWQDQ64ZV6ZL2S3LAGW4SY7NTCMWIVL";

    pub(super) fn make_tool_with_kind(
        name: &'static str,
        value_kind: ToolValueKind,
    ) -> ToolDescriptor {
        ToolDescriptor::from_registration(&McpToolRegistration {
            name,
            destructive_hint: true,
            read_only_hint: false,
            chain_id_required: true,
            value_kind,
        })
    }

    pub(super) fn make_tool(name: &'static str) -> ToolDescriptor {
        make_tool_with_kind(name, ToolValueKind::ReadOnly)
    }

    pub(super) fn make_testnet_profile(service: &str, account: &str) -> Profile {
        Profile::builder_testnet(service, account, "n-svc", "n-acct").build()
    }

    pub(super) fn make_profile() -> Profile {
        make_testnet_profile("alice", "acct")
    }

    pub(super) fn make_base_ctx<'a>(
        tool: &'a ToolDescriptor,
        profile: &'a Profile,
        args: &'a serde_json::Value,
        store: &'a PolicyStateStore,
    ) -> EvalContext<'a> {
        EvalContext::new(tool, args, "alice", profile, store, TEST_NOW_MS)
    }

    pub(super) fn make_derived_ctx<'a>(
        tool: &'a ToolDescriptor,
        profile: &'a Profile,
        args: &'a serde_json::Value,
        store: &'a PolicyStateStore,
    ) -> EvalContext<'a> {
        make_base_ctx(tool, profile, args, store)
            .with_value(derive_value_class(tool.name.as_str(), args))
    }

    pub(super) fn make_bundle_ctx<'a>(
        tool: &'a ToolDescriptor,
        profile: &'a Profile,
        args: &'a serde_json::Value,
        store: &'a PolicyStateStore,
        view: Option<&'a BundleView<'a>>,
    ) -> EvalContext<'a> {
        let ctx = make_base_ctx(tool, profile, args, store);
        match view {
            Some(view) => ctx.with_bundle(view),
            None => ctx,
        }
    }

    pub(super) fn token_transfer(asset: &str, amount: i128) -> InnerOpDescriptor {
        InnerOpDescriptor::TokenTransfer {
            asset: asset.to_owned(),
            from: ADDR_FROM.to_owned(),
            to: ADDR_TO.to_owned(),
            amount,
        }
    }

    pub(super) fn generic_inner(target: &str, fn_name: &str) -> InnerOpDescriptor {
        InnerOpDescriptor::Generic {
            target: target.to_owned(),
            fn_name: fn_name.to_owned(),
        }
    }

    pub(super) fn two_native_payment_legs(amount_a: i128, amount_b: i128) -> ValueClass {
        ValueClass::Value(ValueEffects::new(vec![
            ValueLeg {
                kind: ActionKind::Payment,
                amount: Some(amount_a),
                asset: Some("native".to_owned()),
                destination: Some("GAAA".to_owned()),
            },
            ValueLeg {
                kind: ActionKind::Payment,
                amount: Some(amount_b),
                asset: Some("native".to_owned()),
                destination: Some("GBBB".to_owned()),
            },
        ]))
    }

    pub(super) fn single_native_payment_leg(amount: i128) -> ValueClass {
        ValueClass::Value(ValueEffects::single(ValueLeg {
            kind: ActionKind::Payment,
            amount: Some(amount),
            asset: Some("native".to_owned()),
            destination: Some("GAAA".to_owned()),
        }))
    }

    pub(super) fn native_lend_and_withdraw_legs(outflow: i128, inflow: i128) -> ValueClass {
        ValueClass::Value(ValueEffects::new(vec![
            ValueLeg {
                kind: ActionKind::Lend,
                amount: Some(outflow),
                asset: Some("native".to_owned()),
                destination: Some("CAAA".to_owned()),
            },
            ValueLeg {
                kind: ActionKind::LendWithdraw,
                amount: Some(inflow),
                asset: Some("native".to_owned()),
                destination: Some("CAAA".to_owned()),
            },
        ]))
    }
}

#[cfg(test)]
mod tests {
    #![allow(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        reason = "test-only"
    )]

    use super::test_fixtures::{
        make_base_ctx, make_profile, make_tool, make_tool_with_kind, two_native_payment_legs,
    };
    use super::*;
    use crate::policy::ToolValueKind;
    use crate::policy::v1::criteria::inner_invocation_count_cap::{
        DEFAULT_INNER_INVOCATION_COUNT_CAP, InnerInvocationCountCapCriterion,
    };
    use crate::profile::schema::Profile;

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    enum BundleLevelCriterionKind {
        InnerInvocationCountCap,
        BundleAggregateCap,
        RestrictBundleToRecognisedKinds,
        BundlePerPeriodCap,
        BundlePerTxCap,
        BundleRateLimit,
    }

    impl BundleLevelCriterionKind {
        const ALL: &'static [Self] = &[
            Self::InnerInvocationCountCap,
            Self::BundleAggregateCap,
            Self::RestrictBundleToRecognisedKinds,
            Self::BundlePerPeriodCap,
            Self::BundlePerTxCap,
            Self::BundleRateLimit,
        ];

        fn criterion(self) -> Box<dyn Criterion> {
            use crate::policy::v1::criteria::bundle_per_period_cap::BundlePerPeriodCapCriterion;
            use crate::policy::v1::criteria::bundle_per_tx_cap::BundlePerTxCapCriterion;
            use crate::policy::v1::criteria::bundle_rate_limit::BundleRateLimitCriterion;
            use crate::policy::v1::criteria::per_period_cap::Window;
            match self {
                Self::InnerInvocationCountCap => Box::new(InnerInvocationCountCapCriterion {
                    max_count: DEFAULT_INNER_INVOCATION_COUNT_CAP,
                }),
                Self::BundleAggregateCap => Box::new(BundleAggregateCapCriterion {
                    asset: None,
                    max_amount: 1,
                }),
                Self::RestrictBundleToRecognisedKinds => {
                    Box::new(RestrictBundleToRecognisedKindsCriterion { enabled: true })
                }
                Self::BundlePerPeriodCap => Box::new(BundlePerPeriodCapCriterion::new(
                    "native".into(),
                    Window::parse("1d").unwrap(),
                    1,
                )),
                Self::BundlePerTxCap => Box::new(BundlePerTxCapCriterion::new("native".into(), 1)),
                Self::BundleRateLimit => Box::new(BundleRateLimitCriterion::new(
                    Window::parse("1m").unwrap(),
                    1,
                )),
            }
        }
    }

    #[test]
    #[serial_test::serial]
    fn bundle_level_criteria_short_circuit_on_single_tx_context() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let tool = make_tool("stellar_pay");
        let args = serde_json::Value::Null;
        let profile = make_profile();
        let store = PolicyStateStore::new();
        let ctx = make_base_ctx(&tool, &profile, &args, &store);

        // The six bundle-level criterion cases listed in `BundleLevelCriterionKind::ALL`.
        assert_eq!(BundleLevelCriterionKind::ALL.len(), 6);

        for kind in BundleLevelCriterionKind::ALL {
            let criterion = kind.criterion();
            assert!(
                criterion.is_bundle_level(),
                "{} must remain bundle-level",
                criterion.kind()
            );
            assert!(
                criterion.evaluate(&ctx).unwrap().is_none(),
                "{} must pass without bundle context",
                criterion.kind()
            );
        }
    }

    // ── Default is_bundle_level for per-inner criteria ─────────────────────────

    /// Per-inner criteria (per_tx_cap, per_period_cap, rate_limit) must return
    /// `false` from `is_bundle_level()`.  The engine uses this flag to skip
    /// them during Phase 2 bundle evaluation; returning `true` would cause the
    /// engine to never call them at per-inner evaluation and silently bypass the
    /// cap.
    #[test]
    fn per_inner_criteria_are_not_bundle_level() {
        use crate::policy::v1::criteria::per_period_cap::{PerPeriodCapCriterion, Window};
        use crate::policy::v1::criteria::per_tx_cap::PerTxCapCriterion;
        use crate::policy::v1::criteria::rate_limit::RateLimitCriterion;

        let per_tx: Box<dyn Criterion> =
            Box::new(PerTxCapCriterion::new("native".into(), 1_000_000_000));
        let per_period: Box<dyn Criterion> = Box::new(PerPeriodCapCriterion::new(
            "native".into(),
            Window::parse("1d").unwrap(),
            1_000_000_000,
        ));
        let rate: Box<dyn Criterion> =
            Box::new(RateLimitCriterion::new(Window::parse("1m").unwrap(), 5));

        assert!(
            !per_tx.is_bundle_level(),
            "per_tx_cap must not be bundle-level"
        );
        assert!(
            !per_period.is_bundle_level(),
            "per_period_cap must not be bundle-level"
        );
        assert!(
            !rate.is_bundle_level(),
            "rate_limit must not be bundle-level"
        );
    }

    // ── Default accumulate_overlay is a no-op ─────────────────────────────────

    /// The `Criterion` default `accumulate_overlay` is a no-op.  An `AlwaysPass`
    /// criterion (which does not override `accumulate_overlay`) must leave the
    /// overlay unchanged after being called.
    #[test]
    #[serial_test::serial]
    fn default_accumulate_overlay_is_noop() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        use crate::policy::v1::bundle::{BundleStateOverlay, InnerOpDescriptor};

        #[derive(Debug)]
        struct AlwaysPass;
        impl Criterion for AlwaysPass {
            fn kind(&self) -> &'static str {
                "always_pass"
            }
            fn evaluate(
                &self,
                _ctx: &EvalContext<'_>,
            ) -> Result<Option<crate::policy::DenyReason>, crate::policy::PolicyError> {
                Ok(None)
            }
        }

        let tool = make_tool("stellar_pay");
        let args = serde_json::Value::Null;
        let profile = make_profile();
        let store = PolicyStateStore::new();
        let ctx = make_base_ctx(&tool, &profile, &args, &store);

        let inner = InnerOpDescriptor::Generic {
            target: "CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAD2KM".into(),
            fn_name: "transfer".into(),
        };
        let mut overlay = BundleStateOverlay::default();

        // Verify overlay starts empty (get returns 0 for any key).
        use crate::policy::v1::criteria::state_store::StateKey;
        let key = StateKey::new("alice", 1, "native", 86_400);
        assert_eq!(overlay.get(&key), 0, "empty overlay must return 0");

        // Call accumulate_overlay on a default-impl criterion.
        let criterion: Box<dyn Criterion> = Box::new(AlwaysPass);
        criterion.accumulate_overlay(&ctx, &inner, &mut overlay);

        // Overlay must remain unchanged: the no-op default must not modify any key.
        assert_eq!(
            overlay.get(&key),
            0,
            "default accumulate_overlay must leave overlay unchanged"
        );
    }

    // ── kind() returns the correct tag for each per-inner criterion ────────────

    #[test]
    fn per_inner_criterion_kind_tags_are_correct() {
        use crate::policy::v1::criteria::minimum_reserve::MinimumReserveCriterion;
        use crate::policy::v1::criteria::per_period_cap::{PerPeriodCapCriterion, Window};
        use crate::policy::v1::criteria::per_tx_cap::PerTxCapCriterion;
        use crate::policy::v1::criteria::rate_limit::RateLimitCriterion;

        let per_tx: Box<dyn Criterion> =
            Box::new(PerTxCapCriterion::new("native".into(), 1_000_000_000));
        let per_period: Box<dyn Criterion> = Box::new(PerPeriodCapCriterion::new(
            "native".into(),
            Window::parse("1h").unwrap(),
            5_000_000_000,
        ));
        let rate: Box<dyn Criterion> =
            Box::new(RateLimitCriterion::new(Window::parse("5m").unwrap(), 10));
        let min_reserve: Box<dyn Criterion> = Box::new(MinimumReserveCriterion::new(5_0000000));

        assert_eq!(per_tx.kind(), "per_tx_cap");
        assert_eq!(per_period.kind(), "per_period_cap");
        assert_eq!(rate.kind(), "rate_limit");
        assert_eq!(min_reserve.kind(), "minimum_reserve");

        for (criterion, kind) in [
            (
                &ApprovalAboveCriterion::new("native".into(), 1) as &dyn Criterion,
                "approval_above",
            ),
            (&BalanceFloorCriterion::new(1), "balance_floor"),
            (&HomeDomainResolvedCriterion::new(), "home_domain_resolved"),
            (&MemoBindingCriterion::new(Vec::new()), "memo_binding"),
            (&QuorumSatisfiedCriterion::new(), "quorum_satisfied"),
        ] {
            assert_eq!(criterion.kind(), kind);
        }
    }

    // ── Bundle-level kind tags are correct ────────────────────────────────────

    #[test]
    fn bundle_level_criterion_kind_tags_are_correct() {
        use crate::policy::v1::criteria::bundle_per_period_cap::BundlePerPeriodCapCriterion;
        use crate::policy::v1::criteria::bundle_per_tx_cap::BundlePerTxCapCriterion;
        use crate::policy::v1::criteria::bundle_rate_limit::BundleRateLimitCriterion;
        use crate::policy::v1::criteria::per_period_cap::Window;

        let inner_cap: Box<dyn Criterion> = Box::new(InnerInvocationCountCapCriterion {
            max_count: DEFAULT_INNER_INVOCATION_COUNT_CAP,
        });
        let agg_cap: Box<dyn Criterion> = Box::new(BundleAggregateCapCriterion {
            asset: None,
            max_amount: 1_000_000_000,
        });
        let restrict: Box<dyn Criterion> =
            Box::new(RestrictBundleToRecognisedKindsCriterion { enabled: true });
        let bpp: Box<dyn Criterion> = Box::new(BundlePerPeriodCapCriterion::new(
            "native".into(),
            Window::parse("1d").unwrap(),
            5_000_000_000,
        ));
        let bpt: Box<dyn Criterion> =
            Box::new(BundlePerTxCapCriterion::new("native".into(), 5_000_000_000));
        let brl: Box<dyn Criterion> = Box::new(BundleRateLimitCriterion::new(
            Window::parse("1m").unwrap(),
            5,
        ));

        assert_eq!(inner_cap.kind(), "inner_invocation_count_cap");
        assert_eq!(agg_cap.kind(), "bundle_aggregate_cap");
        assert_eq!(restrict.kind(), "restrict_bundle_to_recognised_kinds");
        assert_eq!(bpp.kind(), "bundle_per_period_cap");
        assert_eq!(bpt.kind(), "bundle_per_tx_cap");
        assert_eq!(brl.kind(), "bundle_rate_limit");
    }

    /// A negative leg lowers no sum: each criterion that sums debits refuses
    /// it, and the two that record a debit refuse to size it.
    #[test]
    #[serial_test::serial]
    fn a_negative_debit_refuses_under_every_cap() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let tool = make_tool_with_kind("stellar_pay", ToolValueKind::MovesValue);
        let args = serde_json::Value::Null;
        let profile = make_profile();
        let store = PolicyStateStore::new();
        let period = per_period_cap::PerPeriodCapCriterion::new(
            "native".into(),
            per_period_cap::Window::parse("1d").unwrap(),
            100,
        );
        let budget = total_budget::TotalBudgetCriterion::new("native".into(), 100);
        let per_tx = per_tx_cap::PerTxCapCriterion::new("native".into(), 100);
        let approval = approval_above::ApprovalAboveCriterion::new("native".into(), 100);
        for legs in [
            two_native_payment_legs(150, -100),
            two_native_payment_legs(-100, 150),
        ] {
            let ctx = make_base_ctx(&tool, &profile, &args, &store)
                .with_policy_digest([5; 32])
                .with_value(legs);
            for criterion in [&per_tx as &dyn Criterion, &period, &budget, &approval] {
                assert!(
                    matches!(
                        criterion.evaluate(&ctx),
                        Err(PolicyError::AccountingInvalid)
                    ),
                    "{}",
                    criterion.kind()
                );
            }
            for criterion in [&period as &dyn Criterion, &budget] {
                assert!(
                    matches!(criterion.size(&ctx, 1), Err(PolicyError::AccountingInvalid)),
                    "{}",
                    criterion.kind()
                );
            }
        }
    }

    // ── Criterion trait object: Send + Sync ───────────────────────────────────

    /// Verify that `Box<dyn Criterion>` satisfies `Send + Sync` bounds, which
    /// the engine requires to hold criteria behind `Arc<PolicyEngineV1>`.
    #[test]
    fn criterion_trait_object_is_send_and_sync() {
        use crate::policy::v1::criteria::per_tx_cap::PerTxCapCriterion;

        fn assert_send_sync<T: Send + Sync>() {}
        assert_send_sync::<Box<dyn Criterion>>();
        // Also verify the concrete type used by the engine.
        assert_send_sync::<PerTxCapCriterion>();
    }
    #[test]
    #[serial_test::serial]
    fn criterion_size_defaults_to_none() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let tool = make_tool_with_kind("stellar_pay", ToolValueKind::MovesValue);
        let args = serde_json::Value::Null;
        let profile = Profile::builder_testnet("criterion", "acct", "n", "acct").build();
        let store = PolicyStateStore::new();
        let ctx = make_base_ctx(&tool, &profile, &args, &store);
        let criterion = per_tx_cap::PerTxCapCriterion::new("native".into(), 100);
        assert!(criterion.size(&ctx, 1).unwrap().is_none());
    }
}
