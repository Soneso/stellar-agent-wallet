//! Minimum-reserve guard criterion.
//!
//! [`MinimumReserveCriterion`] refuses to allow a transaction that would leave
//! the source account below its Stellar minimum reserve plus a configured safety
//! margin.
//!
//! # TOML shape
//!
//! ```toml
//! { kind = "minimum_reserve", margin_stroops = 5_0000000 }
//! ```
//!
//! # Logic
//!
//! `amount_stroops` is the sum of the call's native-XLM debit (outflow) legs,
//! read from the typed value descriptor ([`EvalContext::value`]); a token-only
//! move is not a native debit and does not reduce the native reserve.
//!
//! ```text
//! reserve_required = account.unspendable_native_stroops(BASE_RESERVE_STROOPS)
//!                  + opened_subentries * BASE_RESERVE_STROOPS
//!                  + margin_stroops
//! post_balance     = pre_balance - (amount_stroops + total_fee_stroops) [checked]
//!
//! if post_balance < reserve_required → DenyReason::MinimumReserveBreached
//! ```
//!
//! `unspendable_native_stroops` is the account's reserve, sponsorship
//! included, plus its selling liabilities: the network lets neither be spent.
//!
//! `opened_subentries` counts the trustline legs whose asset the account
//! view does not show a trustline for, including a view that cannot tell.
//! A trustline that already exists adds no reserve.
//!
//! # Missing account view (fail-closed)
//!
//! When `ctx.provisional` is `true`, evaluation returns `Ok(None)` before
//! value classification or account reads. In strict evaluation
//! (`ctx.provisional == false`), an unsizable call is denied with
//! `DenyReason::UnsizableValueEffect` before reading the account view.
//! Otherwise, a missing `ctx.account_view` returns
//! `Err(PolicyError::CriterionEvaluationFailed)` rather than passing.
//!
//! Strict dispatch sites must supply `ctx.account_view` (such as via
//! `AccountViewAdapter`) for policies with `kind = "minimum_reserve"` to
//! succeed.
//!
//! # CAP-0073 note
//!
//! If CAP-0073 is accepted by the Stellar protocol, the reserve formula
//! `(2 + subentries + net_sponsoring) * base_reserve` may change.  Update
//! `AccountReservesView::unspendable_native_stroops` at protocol release.

use crate::policy::v1::criteria::Criterion;
use crate::policy::v1::value::{ActionKind, ValueEffects, ValueGate, classify_value};
use crate::policy::v1::{AccountReserveLookupError, AccountReservesView, EvalContext};
use crate::policy::{DenyReason, PolicyError};
use crate::protocol_consts::BASE_RESERVE_STROOPS;

// ─────────────────────────────────────────────────────────────────────────────
// MinimumReserveCriterion
// ─────────────────────────────────────────────────────────────────────────────

/// Minimum-reserve guard criterion.
///
/// Checks that the account balance after the transaction will be at least
/// `unspendable_native_stroops(BASE_RESERVE_STROOPS) + margin_stroops`, plus
/// one `BASE_RESERVE_STROOPS` for each trustline the call opens.
///
/// # Missing account view (fail-closed)
///
/// Provisional evaluation (`ctx.provisional == true`) returns `Ok(None)`
/// before value classification or account access. In strict evaluation, an
/// unsizable call denies with `DenyReason::UnsizableValueEffect` before
/// reading the account view, and a missing `ctx.account_view` returns
/// `Err(PolicyError::CriterionEvaluationFailed)`.
///
/// Strict dispatch sites must supply `ctx.account_view` (such as via
/// `AccountViewAdapter`) for policies with `kind = "minimum_reserve"` to
/// succeed.
///
/// # CAP-0073 note
///
/// If CAP-0073 is accepted by the Stellar protocol, the reserve formula
/// `(2 + subentries + net_sponsoring) * base_reserve` may change.  Update
/// `AccountReservesView::unspendable_native_stroops` at protocol release.
///
/// # Examples
///
/// ```
/// use stellar_agent_core::policy::v1::criteria::minimum_reserve::MinimumReserveCriterion;
/// use stellar_agent_core::policy::v1::criteria::Criterion;
///
/// let criterion = MinimumReserveCriterion::new(5_0000000);
/// assert_eq!(criterion.kind(), "minimum_reserve");
/// assert_eq!(criterion.margin_stroops(), 5_0000000);
/// ```
#[derive(Debug, Clone)]
pub struct MinimumReserveCriterion {
    /// Safety margin in stroops added to the protocol minimum reserve.
    margin_stroops: i64,
}

impl MinimumReserveCriterion {
    /// Constructs a new [`MinimumReserveCriterion`].
    ///
    /// `margin_stroops` is added to the reserve and selling liabilities of the
    /// account and to one `BASE_RESERVE_STROOPS` for each trustline the call
    /// opens.
    ///
    /// # Examples
    ///
    /// ```
    /// use stellar_agent_core::policy::v1::criteria::minimum_reserve::MinimumReserveCriterion;
    ///
    /// let criterion = MinimumReserveCriterion::new(1_0000000); // 1 XLM margin
    /// assert_eq!(criterion.margin_stroops(), 1_0000000);
    /// ```
    #[must_use]
    pub fn new(margin_stroops: i64) -> Self {
        Self { margin_stroops }
    }

    /// Returns the configured safety margin in stroops.
    #[must_use]
    pub fn margin_stroops(&self) -> i64 {
        self.margin_stroops
    }
}

impl Criterion for MinimumReserveCriterion {
    fn kind(&self) -> &'static str {
        "minimum_reserve"
    }

    /// Evaluates the minimum-reserve guard.
    ///
    /// Returns `Ok(None)` when the post-transaction balance is at or above the
    /// required reserve (`unspendable_native_stroops + opened_subentries *
    /// BASE_RESERVE_STROOPS + margin_stroops`), where `opened_subentries`
    /// counts the trustlines the call opens.
    ///
    /// Returns `Ok(Some(DenyReason::MinimumReserveBreached))` when the
    /// post-transaction balance would fall below the required reserve.
    ///
    /// Returns `Ok(Some(DenyReason::UnsizableValueEffect))` first when the
    /// call's value cannot be sized.
    ///
    /// Returns `Ok(None)` without reading the account when the evaluation is
    /// provisional.
    ///
    /// # Errors
    ///
    /// - [`PolicyError::CriterionEvaluationFailed`] when `ctx.account_view`
    ///   is `None` for a call whose value is sized or read only.
    /// - [`PolicyError::CriterionEvaluationFailed`] when
    ///   `account_view.balance_stroops()` or
    ///   `account_view.unspendable_native_stroops()` returns an error
    ///   (amount unreadable or parse failure, or no valid reserve).
    /// - [`PolicyError::CriterionEvaluationFailed`] when a native-XLM debit leg
    ///   of the value descriptor carries no resolvable amount; an unresolvable
    ///   native debit refuses rather than passing as a zero debit.
    /// - [`PolicyError::AccountingInvalid`] for negative debit or fee facts,
    ///   or a malformed or missing classic fee.
    /// - [`PolicyError::AccountingOverflow`] when native arithmetic overflows.
    fn evaluate(&self, ctx: &EvalContext<'_>) -> Result<Option<DenyReason>, PolicyError> {
        // A provisional evaluation reads no account; the strict evaluation
        // before signing applies this check.
        if ctx.provisional {
            return Ok(None);
        }
        let effects = match classify_value(ctx) {
            ValueGate::Deny(reason) => return Ok(Some(reason)),
            ValueGate::NotApplicable => None,
            ValueGate::Effects(effects) => Some(effects),
        };
        // Fail-closed: account_view = None means the dispatch site has not
        // wired up the account state.  Silently passing would allow every
        // call to bypass the reserve guard when the wiring is absent.
        let account_view =
            ctx.account_view
                .ok_or_else(|| PolicyError::CriterionEvaluationFailed {
                    detail: format!(
                        "minimum_reserve criterion configured for tool '{}' but \
                 account_view was not populated by the dispatch site; \
                 AccountViewAdapter wiring required to enable reserve checking at runtime",
                        ctx.tool.name
                    ),
                })?;

        let read_failed =
            |what: &str, e: AccountReserveLookupError| PolicyError::CriterionEvaluationFailed {
                detail: format!(
                    "minimum_reserve: failed to read account {what} for tool '{}': {e}",
                    ctx.tool.name
                ),
            };
        let pre_balance = account_view
            .balance_stroops()
            .map_err(|e| read_failed("balance", e))?;
        let unspendable_stroops = account_view
            .unspendable_native_stroops(BASE_RESERVE_STROOPS)
            .map_err(|e| read_failed("reserve", e))?;

        let amount_stroops = extract_amount_stroops(ctx, effects)?;
        let total_fee_stroops = extract_total_fee_stroops(ctx)?;

        // The reserve compare and the `DenyReason` payload are i128 end to end.
        // `amount_stroops` may carry an i128 token quantity. The balance, the
        // fee, the opened reserve, and the margin are i64 at their sources and
        // are promoted here, so no term is narrowed or clamped.
        let pre_balance = i128::from(pre_balance);
        let debit = amount_stroops
            .checked_add(i128::from(total_fee_stroops))
            .ok_or(PolicyError::AccountingOverflow)?;
        let post_balance = pre_balance
            .checked_sub(debit)
            .ok_or(PolicyError::AccountingOverflow)?;

        let opened = effects.map_or(0, |effects| {
            opened_subentries(
                effects,
                account_view,
                ctx.profile.chain_id.network_passphrase(),
            )
        });
        let reserve_required_stroops = unspendable_stroops
            .checked_add(i128::from(opened) * i128::from(BASE_RESERVE_STROOPS))
            .and_then(|required| required.checked_add(i128::from(self.margin_stroops)))
            .ok_or(PolicyError::AccountingOverflow)?;

        if post_balance < reserve_required_stroops {
            return Ok(Some(DenyReason::MinimumReserveBreached {
                reserve_required_stroops,
                balance_stroops: pre_balance,
            }));
        }

        Ok(None)
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// Helpers
// ─────────────────────────────────────────────────────────────────────────────

/// Extracts the transaction's native-XLM debit in stroops from the classified
/// value effects.
///
/// - `None` (no value effect) returns `0`; the reserve check still runs on the
///   decoded envelope fee via [`extract_total_fee_stroops`].
/// - `Some(effects)` sums the debit legs whose asset is native, including
///   aliases and the current network's native asset contract. A non-native leg
///   (a token-only move) contributes 0 to the reserve debit because it does
///   not reduce the native reserve. A native debit leg with an unresolvable
///   (`None`) amount is refused fail-closed so an unresolvable server-derived
///   amount is never sized as a zero debit.
///
/// # Errors
///
/// Returns [`PolicyError::CriterionEvaluationFailed`] when a native debit leg
/// carries no resolvable amount, [`PolicyError::AccountingInvalid`] for a
/// negative native debit, and [`PolicyError::AccountingOverflow`] on overflow.
pub(super) fn extract_amount_stroops(
    ctx: &EvalContext<'_>,
    effects: Option<&ValueEffects>,
) -> Result<i128, PolicyError> {
    let Some(effects) = effects else {
        return Ok(0);
    };

    let mut sum: i128 = 0;
    for leg in effects.legs() {
        if !leg.is_native_debit(ctx.profile.chain_id.network_passphrase()) {
            // A non-native debit (or a non-debit leg such as Claim/Trustline)
            // does not reduce the native reserve.
            continue;
        }
        let amount = leg
            .amount
            .ok_or_else(|| PolicyError::CriterionEvaluationFailed {
                detail: format!(
                    "minimum_reserve: unresolvable amount for a native debit leg of tool '{}'",
                    ctx.tool.name
                ),
            })?;
        sum = super::add_debit(sum, amount)?.ok_or(PolicyError::AccountingOverflow)?;
    }

    Ok(sum)
}

/// Counts the subentries the legs of `effects` open on the account of
/// `account_view`, with assets compared under `network_passphrase`.
///
/// A trustline leg opens one unless the account view shows a trustline for
/// its asset. A view that cannot tell, or a leg without an asset, counts as
/// opening one. Every other leg kind opens no subentry on the source.
#[must_use]
pub fn opened_subentries(
    effects: &ValueEffects,
    account_view: &dyn AccountReservesView,
    network_passphrase: &str,
) -> i64 {
    let opened = effects
        .legs()
        .iter()
        .filter(|leg| leg.kind == ActionKind::Trustline)
        .filter(|leg| {
            leg.asset
                .as_deref()
                .and_then(|asset| account_view.holds_trustline(asset, network_passphrase))
                != Some(true)
        })
        .count();
    i64::try_from(opened).unwrap_or(i64::MAX)
}

/// Extracts the decoded envelope's total transaction fee in stroops.
///
/// `decode_authoritative_args` and the CLI full-mode argument maps write this
/// value as a JSON number. A missing fee is allowed only for a value-less
/// action or x402 authorization, whose payer pays no envelope fee here.
pub(super) fn extract_total_fee_stroops(ctx: &EvalContext<'_>) -> Result<i64, PolicyError> {
    let fee = match ctx.args.get("total_fee_stroops") {
        Some(value) => value.as_i64().ok_or(PolicyError::AccountingInvalid)?,
        None => match classify_value(ctx) {
            ValueGate::NotApplicable => 0,
            ValueGate::Effects(effects)
                if effects
                    .legs()
                    .iter()
                    .all(|leg| leg.kind == crate::policy::v1::value::ActionKind::X402Payment) =>
            {
                0
            }
            _ => return Err(PolicyError::AccountingInvalid),
        },
    };
    if fee < 0 {
        return Err(PolicyError::AccountingInvalid);
    }
    Ok(fee)
}

// ─────────────────────────────────────────────────────────────────────────────
// Tests
// ─────────────────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    #![allow(
        clippy::unwrap_used,
        clippy::expect_used,
        reason = "test-only; panics acceptable in unit tests"
    )]

    use serde_json::json;

    use super::*;
    use crate::policy::ToolDescriptor;
    use crate::policy::v1::criteria::state_store::PolicyStateStore;
    use crate::policy::v1::criteria::test_fixtures::{
        make_derived_ctx, make_profile, make_tool, make_tool_with_kind,
    };
    use crate::profile::schema::Profile;

    // ── Test double ──────────────────────────────────────────────────────────

    #[derive(Debug)]
    struct MockAccountView {
        balance: i64,
        subentries: i64,
        trust: Option<bool>,
    }

    impl MockAccountView {
        const fn new(balance: i64, subentries: i64) -> Self {
            Self {
                balance,
                subentries,
                trust: None,
            }
        }
    }

    impl AccountReservesView for MockAccountView {
        fn unspendable_native_stroops(
            &self,
            base_reserve: i64,
        ) -> Result<i128, AccountReserveLookupError> {
            Ok(i128::from((2 + self.subentries) * base_reserve))
        }

        fn balance_stroops(&self) -> Result<i64, AccountReserveLookupError> {
            Ok(self.balance)
        }

        fn holds_trustline(&self, _asset: &str, _network_passphrase: &str) -> Option<bool> {
            self.trust
        }
    }

    fn make_ctx<'a>(
        tool: &'a ToolDescriptor,
        profile: &'a Profile,
        args: &'a serde_json::Value,
        store: &'a PolicyStateStore,
        account_view: Option<&'a dyn AccountReservesView>,
    ) -> EvalContext<'a> {
        let ctx = make_derived_ctx(tool, profile, args, store);
        match account_view {
            Some(view) => ctx.with_account_view(view),
            None => ctx,
        }
    }

    /// Verifies fail-closed behaviour: absent account_view returns an Err rather
    /// than silently passing.
    #[test]
    #[serial_test::serial]
    fn absent_account_view_fails_closed() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let store = PolicyStateStore::new();
        let criterion = MinimumReserveCriterion::new(5_0000000);
        let args = json!({ "amount": "10 XLM", "asset": "native" });
        let tool = make_tool("stellar_pay");
        let profile = make_profile();
        let ctx = make_ctx(&tool, &profile, &args, &store, None);
        let result = criterion.evaluate(&ctx);
        assert!(
            matches!(result, Err(PolicyError::CriterionEvaluationFailed { .. })),
            "absent account_view must produce CriterionEvaluationFailed (fail-closed), \
             got {result:?}"
        );
    }

    #[test]
    #[serial_test::serial]
    fn post_balance_above_reserve_passes() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let store = PolicyStateStore::new();
        let criterion = MinimumReserveCriterion::new(5_0000000); // 5 XLM margin

        // Account: balance 200 XLM, 0 subentries.
        // Reserve: (2+0) * 5_000_000 = 10_000_000 + 50_000_000 margin = 60_000_000 stroops.
        // Sending 100 XLM: post_balance = 2_000_000_000 - 1_000_000_000 = 1_000_000_000 > 60_000_000.
        let view = MockAccountView::new(2_000_000_000, 0); // 200 XLM
        let args = json!({ "total_fee_stroops": 0, "amount": "100 XLM", "asset": "native" });
        let tool = make_tool("stellar_pay");
        let profile = make_profile();
        let ctx = make_ctx(&tool, &profile, &args, &store, Some(&view));
        let result = criterion.evaluate(&ctx).unwrap();
        assert!(
            result.is_none(),
            "200 XLM balance sending 100 XLM should pass reserve check"
        );
    }

    #[test]
    #[serial_test::serial]
    fn post_balance_below_reserve_breaches() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let store = PolicyStateStore::new();
        let criterion = MinimumReserveCriterion::new(5_0000000); // 5 XLM margin

        // Account: balance 12 XLM, 0 subentries.
        // Reserve: 60_000_000 stroops (10_000_000 protocol + 50_000_000 margin).
        // Sending 11 XLM: post_balance = 120_000_000 - 110_000_000 = 10_000_000 < 60_000_000.
        let view = MockAccountView::new(120_000_000, 0); // 12 XLM
        let args = json!({ "total_fee_stroops": 0, "amount": "11 XLM", "asset": "native" });
        let tool = make_tool("stellar_pay");
        let profile = make_profile();
        let ctx = make_ctx(&tool, &profile, &args, &store, Some(&view));
        let result = criterion.evaluate(&ctx).unwrap();
        assert!(
            matches!(result, Some(DenyReason::MinimumReserveBreached { .. })),
            "12 XLM balance sending 11 XLM should breach the reserve"
        );
    }

    #[test]
    #[serial_test::serial]
    fn amount_exceeding_balance_still_catches_breach() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let store = PolicyStateStore::new();
        let criterion = MinimumReserveCriterion::new(0); // no margin

        // Sending more than the balance leaves a negative result, below
        // the protocol reserve of 10_000_000 stroops.
        let view = MockAccountView::new(50_000_000, 0); // 5 XLM
        let args = json!({ "total_fee_stroops": 0, "amount": "100 XLM", "asset": "native" });
        let tool = make_tool("stellar_pay");
        let profile = make_profile();
        let ctx = make_ctx(&tool, &profile, &args, &store, Some(&view));
        let result = criterion.evaluate(&ctx).unwrap();
        assert!(
            matches!(result, Some(DenyReason::MinimumReserveBreached { .. })),
            "amount greater than balance must breach reserve"
        );
    }

    #[test]
    #[serial_test::serial]
    fn margin_adds_to_reserve_requirement() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let store = PolicyStateStore::new();
        // Large margin to test it's correctly added.
        let criterion = MinimumReserveCriterion::new(50_000_000); // 5 XLM margin

        // Balance 30 XLM, 0 subentries.
        // Reserve: (2+0)*5_000_000 = 10_000_000 + 50_000_000 margin = 60_000_000.
        // Sending 10 XLM: post = 300_000_000 - 100_000_000 = 200_000_000 > 60_000_000 → passes.
        let view = MockAccountView::new(300_000_000, 0);
        let args = json!({ "total_fee_stroops": 0, "amount": "10 XLM", "asset": "native" });
        let tool = make_tool("stellar_pay");
        let profile = make_profile();
        let ctx = make_ctx(&tool, &profile, &args, &store, Some(&view));
        let result = criterion.evaluate(&ctx).unwrap();
        assert!(result.is_none(), "should pass with sufficient margin");
    }

    #[test]
    #[serial_test::serial]
    fn exact_reserve_boundary_passes() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let store = PolicyStateStore::new();
        let criterion = MinimumReserveCriterion::new(5_000_000);

        let view = MockAccountView::new(120_000_000, 0);
        // Balance 12 XLM, 0 subentries.
        // Reserve: (2+0)*5_000_000 = 10_000_000 + 5_000_000 margin = 15_000_000.
        // Sending 104_990_000 bare stroops + 10_000 decoded envelope fee leaves
        // exactly 15_000_000.
        let args = json!({
            "amount": "104990000", // bare-stroops form intentionally exercises parser fallback.
            "asset": "native",
            "total_fee_stroops": 10_000
        });
        let tool = make_tool("stellar_pay");
        let profile = make_profile();
        let ctx = make_ctx(&tool, &profile, &args, &store, Some(&view));
        let result = criterion.evaluate(&ctx).unwrap();
        assert!(
            result.is_none(),
            "post balance exactly equal to required reserve must pass"
        );
    }

    #[test]
    #[serial_test::serial]
    fn create_account_starting_balance_participates_in_reserve_check() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let store = PolicyStateStore::new();
        let criterion = MinimumReserveCriterion::new(5_000_000);

        let view = MockAccountView::new(120_000_000, 0);
        let args = json!({ "total_fee_stroops": 0, "starting_balance": "11 XLM" });
        let tool = make_tool("stellar_create_account");
        let profile = make_profile();
        let ctx = make_ctx(&tool, &profile, &args, &store, Some(&view));
        let result = criterion.evaluate(&ctx).unwrap();
        assert!(
            matches!(result, Some(DenyReason::MinimumReserveBreached { .. })),
            "create-account starting_balance must be counted as the transaction debit"
        );
    }

    #[test]
    #[serial_test::serial]
    fn total_fee_stroops_can_push_post_balance_below_reserve() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let store = PolicyStateStore::new();
        let criterion = MinimumReserveCriterion::new(5_000_000);

        let view = MockAccountView::new(120_000_000, 0);
        // Balance 12 XLM, 0 subentries.
        // Reserve: (2+0)*5_000_000 = 10_000_000 + 5_000_000 margin = 15_000_000.
        // Sending 104_990_000 bare stroops + 10_001 decoded envelope fee leaves
        // 14_999_999.
        let args = json!({
            "amount": "104990000", // bare-stroops form intentionally exercises parser fallback.
            "asset": "native",
            "total_fee_stroops": 10_001
        });
        let tool = make_tool("stellar_pay");
        let profile = make_profile();
        let ctx = make_ctx(&tool, &profile, &args, &store, Some(&view));
        let result = criterion.evaluate(&ctx).unwrap();
        assert!(
            matches!(result, Some(DenyReason::MinimumReserveBreached { .. })),
            "total_fee_stroops must participate in the reserve debit"
        );
    }

    #[test]
    #[serial_test::serial]
    fn extract_total_fee_stroops_reads_the_decoder_key() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let store = PolicyStateStore::new();
        let args = json!({
            "amount": "1 XLM",
            "asset": "native",
            "total_fee_stroops": 12_345
        });
        let tool = make_tool("stellar_pay_commit");
        let profile = make_profile();
        let ctx = make_ctx(&tool, &profile, &args, &store, None);

        assert_eq!(extract_total_fee_stroops(&ctx).unwrap(), 12_345);
    }

    #[test]
    #[serial_test::serial]
    fn minimum_reserve_counts_the_envelope_fee() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        use stellar_xdr::{
            Asset, Limits, Memo, MuxedAccount, Operation, OperationBody, PaymentOp, Preconditions,
            SequenceNumber, Transaction, TransactionEnvelope, TransactionExt,
            TransactionV1Envelope, Uint256, VecM, WriteXdr,
        };

        let amount = 1_000_000_000;
        let margin = 50_000_000;
        let envelope = TransactionEnvelope::Tx(TransactionV1Envelope {
            tx: Transaction {
                source_account: MuxedAccount::Ed25519(Uint256([2; 32])),
                fee: 100,
                seq_num: SequenceNumber(1),
                cond: Preconditions::None,
                memo: Memo::None,
                operations: vec![Operation {
                    source_account: None,
                    body: OperationBody::Payment(PaymentOp {
                        destination: MuxedAccount::Ed25519(Uint256([4; 32])),
                        asset: Asset::Native,
                        amount,
                    }),
                }]
                .try_into()
                .unwrap(),
                ext: TransactionExt::V0,
            },
            signatures: VecM::default(),
        })
        .to_xdr_base64(Limits::none())
        .unwrap();
        let mut args =
            crate::envelope_decode::decode_authoritative_args(&envelope, "stellar_pay_commit")
                .unwrap();
        let store = PolicyStateStore::new();
        let criterion = MinimumReserveCriterion::new(margin);
        let view = MockAccountView::new(amount + 2 * BASE_RESERVE_STROOPS + margin, 0);
        let tool = make_tool("stellar_pay_commit");
        let profile = make_profile();
        let ctx = make_ctx(&tool, &profile, &args, &store, Some(&view));
        let result = criterion.evaluate(&ctx).unwrap();
        assert!(
            matches!(result, Some(DenyReason::MinimumReserveBreached { .. })),
            "the decoded envelope fee must push the payment below the reserve: {result:?}"
        );

        args.as_object_mut().unwrap().remove("total_fee_stroops");
        let ctx = make_ctx(&tool, &profile, &args, &store, Some(&view));
        assert!(
            matches!(
                criterion.evaluate(&ctx),
                Err(PolicyError::AccountingInvalid)
            ),
            "a decoded classic action without its fee cannot establish the reserve"
        );
    }

    // ── Real production args shapes ───────────────────────────────────────────
    // The native-XLM debit is sized from the descriptor's outflow leg (resolved
    // from `amount_stroops` / `starting_balance_stroops`); a leg whose amount is
    // unresolvable denies rather than counting a 0 debit.

    /// A commit-time `stellar_pay_commit` authoritative_args shape that breaches
    /// the reserve on its native debit is denied.
    #[test]
    #[serial_test::serial]
    fn pay_commit_authoritative_args_shape_breach_is_caught() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let store = PolicyStateStore::new();
        let criterion = MinimumReserveCriterion::new(5_000_000);

        let view = MockAccountView::new(120_000_000, 0); // 12 XLM
        // Reserve: (2+0)*5_000_000 = 10_000_000 + 5_000_000 margin = 15_000_000.
        // Sending 11 XLM (110_000_000 stroops) plus 100-stroop fee:
        // post = 120_000_000 - 110_000_100 = 9_999_900 < 15_000_000 -> breach.
        let args = json!({
            "source": "GAAA",
            "total_fee_stroops": 100u32,
            "destination": "GBBB",
            "amount_stroops": "110000000",
            "asset": "XLM",
            "memo": serde_json::Value::Null,
        });
        let tool = make_tool("stellar_pay_commit");
        let profile = make_profile();
        let ctx = make_ctx(&tool, &profile, &args, &store, Some(&view));
        let result = criterion.evaluate(&ctx).unwrap();
        assert!(
            matches!(result, Some(DenyReason::MinimumReserveBreached { .. })),
            "the real debit from amount_stroops must be seen, not silently \
             defaulted to 0: {result:?}"
        );
    }

    /// Simulate-time `stellar_create_account` args_value shape (only
    /// `starting_balance_stroops`, never the legacy `starting_balance` key)
    /// breaches the reserve on the real debit.
    #[test]
    #[serial_test::serial]
    fn create_account_simulate_resolved_only_shape_breach_is_now_caught() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let store = PolicyStateStore::new();
        let criterion = MinimumReserveCriterion::new(5_000_000);

        let view = MockAccountView::new(120_000_000, 0);
        let args = json!({ "total_fee_stroops": 0,
            "chain_id": "stellar:testnet",
            "source": "GAAA",
            "destination": "GBBB",
            "starting_balance_stroops": "110000000",
        });
        let tool = make_tool("stellar_create_account");
        let profile = make_profile();
        let ctx = make_ctx(&tool, &profile, &args, &store, Some(&view));
        let result = criterion.evaluate(&ctx).unwrap();
        assert!(
            matches!(result, Some(DenyReason::MinimumReserveBreached { .. })),
            "the real debit from starting_balance_stroops must be seen: {result:?}"
        );
    }

    /// Commit-time `stellar_create_account_commit` authoritative_args shape.
    #[test]
    #[serial_test::serial]
    fn create_account_commit_authoritative_args_shape_breach_is_now_caught() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let store = PolicyStateStore::new();
        let criterion = MinimumReserveCriterion::new(5_000_000);

        let view = MockAccountView::new(120_000_000, 0);
        let args = json!({
            "source": "GAAA",
            "total_fee_stroops": 100u32,
            "destination": "GBBB",
            "starting_balance_stroops": "110000000",
        });
        let tool = make_tool("stellar_create_account_commit");
        let profile = make_profile();
        let ctx = make_ctx(&tool, &profile, &args, &store, Some(&view));
        let result = criterion.evaluate(&ctx).unwrap();
        assert!(
            matches!(result, Some(DenyReason::MinimumReserveBreached { .. })),
            "the real debit must be seen at commit time too: {result:?}"
        );
    }

    /// Version-crossing: a resolved key carrying a legacy JSON number must
    /// still parse correctly.
    #[test]
    #[serial_test::serial]
    fn version_crossing_numeric_amount_stroops_still_parses() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let store = PolicyStateStore::new();
        let criterion = MinimumReserveCriterion::new(5_000_000);

        let view = MockAccountView::new(120_000_000, 0);
        let args =
            json!({ "total_fee_stroops": 0, "amount_stroops": 110_000_000i64, "asset": "native" });
        let tool = make_tool("stellar_pay");
        let profile = make_profile();
        let ctx = make_ctx(&tool, &profile, &args, &store, Some(&view));
        let result = criterion.evaluate(&ctx).unwrap();
        assert!(
            matches!(result, Some(DenyReason::MinimumReserveBreached { .. })),
            "numeric amount_stroops must still be seen as the real debit"
        );
    }

    /// A genuinely amount-less tool still gets the 0-default fail-open
    /// posture (the reserve check fires on the fee alone, via
    /// `extract_total_fee_stroops`, not on a fabricated amount).
    #[test]
    #[serial_test::serial]
    fn genuinely_amount_less_tool_still_defaults_amount_to_zero() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let store = PolicyStateStore::new();
        let criterion = MinimumReserveCriterion::new(5_000_000);

        let view = MockAccountView::new(120_000_000, 0);
        let args = json!({});
        let tool = make_tool("stellar_balances");
        let profile = make_profile();
        let ctx = make_ctx(&tool, &profile, &args, &store, Some(&view));
        let result = criterion.evaluate(&ctx).unwrap();
        assert!(
            result.is_none(),
            "an amount-less tool with ample balance must pass (0 debit + 0 fee)"
        );
    }

    /// A present-but-malformed resolved-key amount is refused, not treated as a
    /// 0 debit: a native-XLM debit leg whose amount cannot be resolved denies
    /// fail-closed rather than bypassing the reserve guard.
    #[test]
    #[serial_test::serial]
    fn malformed_resolved_key_amount_is_refused_not_silently_zeroed() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let store = PolicyStateStore::new();
        let criterion = MinimumReserveCriterion::new(5_000_000);

        let view = MockAccountView::new(120_000_000, 0);
        let args = json!({
            "source": "GAAA",
            "total_fee_stroops": 100u32,
            "destination": "GBBB",
            "amount_stroops": "not-a-number",
            "asset": "XLM",
            "memo": serde_json::Value::Null,
        });
        let tool = make_tool("stellar_pay_commit");
        let profile = make_profile();
        let ctx = make_ctx(&tool, &profile, &args, &store, Some(&view));
        let result = criterion.evaluate(&ctx);
        assert!(
            matches!(result, Err(PolicyError::CriterionEvaluationFailed { .. })),
            "a malformed amount_stroops value must refuse (CriterionEvaluationFailed), \
             not silently pass with a 0 debit: {result:?}"
        );
    }

    // ── Fail-closed value-descriptor matrix ─────────────────────────────────

    /// A `MovesValue` tool the descriptor derivation has not classified
    /// (`derive_value_class` falls through to `ReadOnly` for any name outside
    /// its match arms) must deny fail-closed rather than passing silently.
    #[test]
    #[serial_test::serial]
    fn moves_value_tool_with_unpopulated_effects_denies_unsizable() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let store = PolicyStateStore::new();
        let criterion = MinimumReserveCriterion::new(5_000_000);
        let view = MockAccountView::new(120_000_000, 0);
        let args = json!({});
        let tool = make_tool_with_kind(
            "stellar_dex_trade",
            crate::policy::ToolValueKind::MovesValue,
        );
        let profile = make_profile();
        let ctx = make_ctx(&tool, &profile, &args, &store, Some(&view));
        let result = criterion.evaluate(&ctx);
        assert!(
            matches!(result, Ok(Some(DenyReason::UnsizableValueEffect { .. }))),
            "a MovesValue tool with no resolved effects must deny fail-closed, got {result:?}"
        );
    }

    #[test]
    #[serial_test::serial]
    fn an_unsizable_value_denies_before_the_account_view() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let store = PolicyStateStore::new();
        let criterion = MinimumReserveCriterion::new(5_000_000);
        let profile = make_profile();
        let args = json!({});
        for tool in [
            make_tool("stellar_sep43_sign_transaction"),
            make_tool_with_kind(
                "stellar_dex_trade",
                crate::policy::ToolValueKind::MovesValue,
            ),
        ] {
            let ctx = make_ctx(&tool, &profile, &args, &store, None);
            assert!(matches!(
                criterion.evaluate(&ctx),
                Ok(Some(DenyReason::UnsizableValueEffect { .. }))
            ));
        }
    }

    /// An opaque-signing call on the single-tx path must deny fail-closed.
    #[test]
    #[serial_test::serial]
    fn opaque_sign_call_denies_unsizable_on_single_tx() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let store = PolicyStateStore::new();
        let criterion = MinimumReserveCriterion::new(5_000_000);
        let view = MockAccountView::new(120_000_000, 0);
        let args = json!({});
        let tool = make_tool("stellar_sep43_sign_transaction");
        let profile = make_profile();
        let ctx = make_ctx(&tool, &profile, &args, &store, Some(&view));
        let result = criterion.evaluate(&ctx);
        assert!(
            matches!(result, Ok(Some(DenyReason::UnsizableValueEffect { .. }))),
            "an opaque-signing call must deny fail-closed on the single-tx path, got {result:?}"
        );
    }

    /// A token-only (non-native) debit leg must NOT reduce the native
    /// reserve: the reserve check sees a 0 debit and passes on a balance that
    /// would otherwise breach if the token amount were (incorrectly) counted
    /// as a native debit.
    #[test]
    #[serial_test::serial]
    fn token_only_non_native_debit_leg_does_not_reduce_native_reserve() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        use crate::policy::v1::value::{ActionKind, ValueClass, ValueEffects, ValueLeg};

        let store = PolicyStateStore::new();
        let criterion = MinimumReserveCriterion::new(5_000_000);

        // Balance 12 XLM, 0 subentries. Reserve required: 15_000_000 stroops.
        // A native debit of this size (110_000_000) would breach
        // (post = 10_000_000 < 15_000_000); a non-native debit of the same
        // size must NOT be counted, leaving post = pre_balance (120_000_000)
        // which passes.
        let view = MockAccountView::new(120_000_000, 0);
        let leg = ValueLeg {
            kind: ActionKind::Payment,
            amount: Some(110_000_000),
            asset: Some("USDC:GA5ZSEJYB37JRC5AVCIA5MOP4RHTM335X2KGX3IHOJAPP5RE34K4KZVN".to_owned()),
            destination: Some("GBBB".to_owned()),
        };
        let args = json!({ "total_fee_stroops": 0 });
        let tool = make_tool("stellar_multicall");
        let profile = make_profile();
        let ctx = EvalContext::new(&tool, &args, "alice", &profile, &store, 1_700_000_000_000)
            .with_account_view(&view)
            .with_value(ValueClass::Value(ValueEffects::single(leg)));
        let result = criterion.evaluate(&ctx).unwrap();
        assert!(
            result.is_none(),
            "a token-only debit must not reduce the native reserve; got {result:?}"
        );
    }

    // ── Subentries the call opens ────────────────────────────────────────────

    const TRUSTED: &str = "USDC:GA5ZSEJYB37JRC5AVCIA5MOP4RHTM335X2KGX3IHOJAPP5RE34K4KZVN";
    /// The envelope fee every subentry case carries.
    const FEE: i64 = 100;
    /// The reserve of an account without subentries.
    const RESERVE: i64 = 2 * BASE_RESERVE_STROOPS;

    /// Evaluates one leg of `kind` over `asset` and `amount` against a view of
    /// `balance` answering `trust`, with margin 0.
    fn evaluate_leg(
        kind: ActionKind,
        asset: Option<&str>,
        amount: Option<i128>,
        balance: i64,
        trust: Option<bool>,
    ) -> Option<DenyReason> {
        use crate::policy::v1::value::{ValueClass, ValueEffects, ValueLeg};
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let store = PolicyStateStore::new();
        let view = MockAccountView {
            balance,
            subentries: 0,
            trust,
        };
        let leg = ValueLeg {
            kind,
            amount,
            asset: asset.map(str::to_owned),
            destination: None,
        };
        let args = json!({ "total_fee_stroops": FEE });
        let tool = make_tool("stellar_trustline");
        let profile = make_profile();
        let ctx = EvalContext::new(&tool, &args, "alice", &profile, &store, 1_700_000_000_000)
            .with_account_view(&view)
            .with_value(ValueClass::Value(ValueEffects::single(leg)));
        MinimumReserveCriterion::new(0).evaluate(&ctx).unwrap()
    }

    fn trustline(balance: i64, trust: Option<bool>) -> Option<DenyReason> {
        evaluate_leg(ActionKind::Trustline, Some(TRUSTED), None, balance, trust)
    }

    /// A new trustline raises the reserve by one base reserve: the balance at
    /// the raised reserve plus the fee passes, one stroop less breaches.
    #[test]
    #[serial_test::serial]
    fn a_new_trustline_adds_one_base_reserve() {
        let boundary = RESERVE + BASE_RESERVE_STROOPS + FEE;
        assert_eq!(trustline(boundary, Some(false)), None);
        assert!(
            matches!(
                trustline(boundary - 1, Some(false)),
                Some(DenyReason::MinimumReserveBreached {
                    reserve_required_stroops,
                    ..
                }) if reserve_required_stroops == i128::from(RESERVE + BASE_RESERVE_STROOPS)
            ),
            "one stroop under the raised reserve must breach"
        );
    }

    /// An existing trustline opens no subentry: the pre-call reserve applies.
    #[test]
    #[serial_test::serial]
    fn an_existing_trustline_adds_no_reserve() {
        let boundary = RESERVE + FEE;
        assert_eq!(trustline(boundary, Some(true)), None);
        assert!(matches!(
            trustline(boundary - 1, Some(true)),
            Some(DenyReason::MinimumReserveBreached { .. })
        ));
    }

    /// A view that cannot tell whether the trustline exists counts it as
    /// opening one.
    #[test]
    #[serial_test::serial]
    fn an_unknown_trustline_adds_one_base_reserve() {
        let boundary = RESERVE + BASE_RESERVE_STROOPS + FEE;
        assert_eq!(trustline(boundary, None), None);
        assert!(
            matches!(
                trustline(boundary - 1, None),
                Some(DenyReason::MinimumReserveBreached { .. })
            ),
            "an unknown trustline must count the added reserve"
        );
    }

    /// A trustline leg without an asset counts as opening one, whatever the
    /// view answers.
    #[test]
    #[serial_test::serial]
    fn a_trustline_leg_without_an_asset_adds_one_base_reserve() {
        let boundary = RESERVE + BASE_RESERVE_STROOPS + FEE;
        let unnamed =
            |balance| evaluate_leg(ActionKind::Trustline, None, None, balance, Some(true));
        assert_eq!(unnamed(boundary), None);
        assert!(matches!(
            unnamed(boundary - 1),
            Some(DenyReason::MinimumReserveBreached { .. })
        ));
    }

    /// Claim, account-creation, payment, DEX trade, lending, vault, and x402
    /// legs open no subentry on the source, even when the view cannot tell
    /// about trustlines.
    #[test]
    #[serial_test::serial]
    fn other_legs_add_no_reserve() {
        let debit = 10_000_000;
        let native = |kind| (kind, Some("native"), Some(i128::from(debit)), debit);
        // A token leg and an inbound leg debit no native balance.
        let token = |kind| (kind, Some(TRUSTED), Some(1), 0);
        for (kind, asset, amount, spent) in [
            (ActionKind::Claim, None, None, 0),
            (ActionKind::Claim, Some(TRUSTED), None, 0),
            native(ActionKind::AccountCreation),
            native(ActionKind::Payment),
            token(ActionKind::Payment),
            native(ActionKind::DexTrade),
            token(ActionKind::DexTrade),
            native(ActionKind::Lend),
            token(ActionKind::Lend),
            token(ActionKind::LendWithdraw),
            native(ActionKind::VaultDeposit),
            token(ActionKind::VaultDeposit),
            token(ActionKind::VaultWithdraw),
            native(ActionKind::X402Payment),
            token(ActionKind::X402Payment),
        ] {
            let boundary = RESERVE + FEE + spent;
            assert_eq!(
                evaluate_leg(kind, asset, amount, boundary, None),
                None,
                "{kind:?} over {asset:?} at the pre-call reserve must pass"
            );
            assert!(
                matches!(
                    evaluate_leg(kind, asset, amount, boundary - 1, None),
                    Some(DenyReason::MinimumReserveBreached { .. })
                ),
                "{kind:?} over {asset:?} one stroop under the pre-call reserve must breach"
            );
        }
    }
}
