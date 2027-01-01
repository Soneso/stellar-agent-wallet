//! Supplies policy reserve and identity views from [`AccountView`].
//!
//! [`AccountViewAdapter`] implements the view traits of `stellar-agent-core`,
//! which cannot depend on this crate. CLI and MCP share it.
//!
//! The dispatch site passes the views as `EvalContext.account_view` and
//! `EvalContext.identity_view`. Without an account view,
//! [`MinimumReserveCriterion`](stellar_agent_core::policy::v1::criteria::minimum_reserve::MinimumReserveCriterion)
//! fails with `PolicyError::CriterionEvaluationFailed`, once the evaluation is not
//! provisional and the value classification has not already denied the call.

use std::sync::Arc;
use stellar_agent_core::policy::v1::asset_equivalence::assets_equivalent;
use stellar_agent_core::policy::v1::{
    AccountIdentityView, AccountReserveLookupError, AccountReservesView,
};
use stellar_agent_core::policy::{
    McpToolRegistration, PolicyEngine, ToolDescriptor, ToolValueKind,
};

use crate::{AccountView, AssetView};
use stellar_agent_core::protected::{
    decision::ProtectedDecision,
    enablement::EnablementRecord,
    verified_policy::{ProtectionsBody, VerifiedPolicy},
};

/// The verified signed policy and the installation's enablement a protected write is
/// authorized under.
pub struct ProtectedPolicy {
    /// The verified signed policy, which has a `[protections]` or
    /// `[mainnet]` table.
    pub verified: VerifiedPolicy,
    /// The verified policy's `[protections]` or `[mainnet]` table.
    pub body: ProtectionsBody,
    /// The enablement bound to the verified policy and the explicit selection.
    pub enablement: EnablementRecord,
}

/// The decisions under which a protected write proceeds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProtectedVerdict {
    /// The policy allows the write without a confirmation ceremony.
    Allow,
    /// The policy requires approval; the confirmation lives `ttl_ms`.
    RequireApproval {
        /// The approval lifetime the evaluated rule permits, in milliseconds.
        ttl_ms: u64,
    },
}

impl ProtectedVerdict {
    /// The policy decision the submission's audit rows carry, the same the MCP
    /// dispatch gate records.
    #[must_use]
    pub fn audit_decision(self) -> stellar_agent_core::audit_log::PolicyDecision {
        match self {
            Self::Allow => stellar_agent_core::audit_log::PolicyDecision::Allow,
            Self::RequireApproval { .. } => {
                stellar_agent_core::audit_log::PolicyDecision::RequireApproval
            }
        }
    }
}

/// What a protected policy evaluation decided.
pub struct ProtectedEvaluation {
    /// The decision the write proceeds under.
    pub verdict: ProtectedVerdict,
    /// The decision with its provenance. The submission recorder takes its legs
    /// from its value effects.
    pub decision: ProtectedDecision,
}

/// A hydrated evaluator, with the signed policy of a V1 engine.
pub struct LoadedPolicyEngine {
    /// Evaluator for the selected policy.
    pub engine: Arc<dyn PolicyEngine>,
    /// The signed policy behind a V1 engine; absent for a Noop engine.
    pub verified: Option<VerifiedPolicy>,
}

/// The descriptor a policy evaluation of `tool_name` on `chain_id` uses. It marks
/// the tool as destructive and bound to a chain.
pub fn tool_descriptor(
    tool_name: &'static str,
    value_kind: ToolValueKind,
    chain_id: &str,
) -> ToolDescriptor {
    let reg = McpToolRegistration {
        name: tool_name,
        destructive_hint: true,
        read_only_hint: false,
        chain_id_required: true,
        value_kind,
    };
    let mut tool_descriptor = ToolDescriptor::from_registration(&reg);
    tool_descriptor.chain_id = chain_id.to_owned();
    tool_descriptor
}

/// Returns `args` with `"total_fee_stroops"` set to `fee` as a JSON number.
///
/// `minimum_reserve` adds this envelope fee to the debit. The decoder of a staged
/// envelope writes the same key with the same type, so both evaluations agree.
#[must_use]
pub fn with_total_fee(
    mut args: serde_json::Map<String, serde_json::Value>,
    fee: u32,
) -> serde_json::Value {
    args.insert("total_fee_stroops".to_owned(), serde_json::Value::from(fee));
    serde_json::Value::Object(args)
}

/// Builds the `stellar_pay` policy args: the asset as the caller wrote it, the
/// complete destination and the amount in base units.
#[must_use]
pub fn pay_policy_args(
    amount_stroops: i64,
    asset_raw: &str,
    destination: &str,
) -> serde_json::Map<String, serde_json::Value> {
    serde_json::Map::from_iter([
        (
            "amount_stroops".to_owned(),
            amount_stroops.to_string().into(),
        ),
        ("asset".to_owned(), asset_raw.into()),
        ("destination".to_owned(), destination.into()),
    ])
}

/// Builds the `stellar_create_account` policy args. Account creation debits
/// the native asset and carries no memo.
#[must_use]
pub fn create_policy_args(
    starting_balance_stroops: i64,
    destination: &str,
) -> serde_json::Map<String, serde_json::Value> {
    serde_json::Map::from_iter([
        (
            "starting_balance_stroops".to_owned(),
            starting_balance_stroops.to_string().into(),
        ),
        ("destination".to_owned(), destination.into()),
        ("memo_kind".to_owned(), "none".into()),
        ("memo".to_owned(), serde_json::Value::Null),
    ])
}

/// Adapts a fetched [`AccountView`] to the policy view traits.
///
/// # Examples
///
/// ```
/// use stellar_agent_network::policy_view::AccountViewAdapter;
/// use stellar_agent_network::{AccountView, AssetView, BalanceView, ThresholdsView};
/// use stellar_agent_core::policy::v1::AccountReservesView;
/// use stellar_agent_core::BASE_RESERVE_STROOPS;
///
/// let view = AccountView::new(
///     "GABC".to_owned(),
///     1,
///     3,
///     vec![BalanceView::new(
///         AssetView::native(),
///         "100.0000000".to_owned(),
///         None,
///         "0.0000000".to_owned(),
///         "0.0000000".to_owned(),
///     )],
///     ThresholdsView::new(1, 0, 0, 0),
///     vec![],
///     None,
///     None,
/// );
/// let adapter = AccountViewAdapter::new(&view);
/// // (2 + 3) * 5_000_000 = 25_000_000
/// assert_eq!(
///     adapter.unspendable_native_stroops(BASE_RESERVE_STROOPS).unwrap(),
///     25_000_000
/// );
/// let stroops = adapter.balance_stroops();
/// assert!(stroops.is_ok());
/// assert_eq!(stroops.unwrap(), 1_000_000_000); // 100 XLM in stroops
/// ```
pub struct AccountViewAdapter<'a>(&'a AccountView);

impl<'a> AccountViewAdapter<'a> {
    /// Wraps a view the caller has already fetched.
    #[must_use]
    pub fn new(view: &'a AccountView) -> Self {
        Self(view)
    }
}

impl AccountReservesView for AccountViewAdapter<'_> {
    fn unspendable_native_stroops(
        &self,
        base_reserve_stroops: i64,
    ) -> Result<i128, AccountReserveLookupError> {
        self.0
            .unspendable_native_stroops(base_reserve_stroops)
            .map_err(|error| lookup_error(&error))
    }

    /// The native balance in stroops, from the first entry of
    /// `AccountView.balances`.
    ///
    /// # Errors
    ///
    /// [`AccountReserveLookupError`] when the first entry is absent or not native,
    /// or when its balance text is malformed or negative.
    fn balance_stroops(&self) -> Result<i64, AccountReserveLookupError> {
        self.0
            .native_balance()
            .and_then(crate::BalanceView::balance_stroops)
            .map_err(|error| lookup_error(&error))
    }

    /// `None` for an asset the read did not request: the view lists only requested
    /// trustlines, so its absence proves nothing.
    fn holds_trustline(&self, asset: &str, network_passphrase: &str) -> Option<bool> {
        let is_asset = |view: &AssetView| {
            view.code
                .as_deref()
                .zip(view.issuer.as_deref())
                .is_some_and(|(code, issuer)| {
                    assets_equivalent(&format!("{code}:{issuer}"), asset, network_passphrase)
                })
        };
        if self
            .0
            .balances
            .iter()
            .any(|b| b.asset.asset_type != crate::account::AssetType::Native && is_asset(&b.asset))
        {
            Some(true)
        } else if self.0.requested_trustlines.iter().any(is_asset) {
            Some(false)
        } else {
            None
        }
    }
}

fn lookup_error(error: &stellar_agent_core::error::WalletError) -> AccountReserveLookupError {
    AccountReserveLookupError {
        detail: error.to_string(),
    }
}

/// The form an [`ObservedAccount`](stellar_agent_core::policy::v1::ObservedAccount)
/// keeps after one live read.
impl AccountReservesView for AccountView {
    fn unspendable_native_stroops(
        &self,
        base_reserve_stroops: i64,
    ) -> Result<i128, AccountReserveLookupError> {
        AccountViewAdapter(self).unspendable_native_stroops(base_reserve_stroops)
    }

    fn balance_stroops(&self) -> Result<i64, AccountReserveLookupError> {
        AccountViewAdapter(self).balance_stroops()
    }

    fn holds_trustline(&self, asset: &str, network_passphrase: &str) -> Option<bool> {
        AccountViewAdapter(self).holds_trustline(asset, network_passphrase)
    }
}

impl AccountIdentityView for AccountViewAdapter<'_> {
    fn home_domain(&self) -> Option<String> {
        self.0.home_domain.clone()
    }

    fn account_id(&self) -> &str {
        &self.0.account_id
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// Tests
// ─────────────────────────────────────────────────────────────────────────────

#[cfg(test)]
pub(crate) mod tests {
    #![allow(
        clippy::unwrap_used,
        clippy::expect_used,
        reason = "test-only; panics acceptable in unit tests"
    )]

    use super::*;
    use crate::{AssetView, BalanceView, ThresholdsView};
    use stellar_agent_core::BASE_RESERVE_STROOPS;
    use stellar_agent_core::policy::v1::criteria::{
        Criterion as _, minimum_reserve::MinimumReserveCriterion,
    };
    use stellar_agent_core::policy::v1::value::derive_value_class;
    use stellar_agent_core::policy::v1::{EvalContext, PolicyStateStore};
    use stellar_agent_core::policy::{DenyReason, PolicyError};

    /// The observed account answers from its one read: the owned view's
    /// facts equal the adapter's, and the observation is the read's own.
    #[tokio::test]
    async fn observed_account_view_keeps_one_read() {
        use stellar_agent_test_support::xdr_fixtures::{account_entry_xdr, account_ledger_key_xdr};
        use wiremock::matchers::method;
        use wiremock::{Mock, MockServer};
        const OWNER: &str = "GAQAA5L65LSYH7CQ3VTJ7F3HHLGCL3DSLAR2Y47263D56MNNGHSQSTVY";
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .respond_with(stellar_agent_test_support::EchoIdResponder::new(
                serde_json::json!({
                    "entries": [{
                        "key": account_ledger_key_xdr(OWNER),
                        "xdr": account_entry_xdr(OWNER, 70_000_000, 3),
                        "lastModifiedLedgerSeq": 6,
                    }],
                    "latestLedger": 300,
                }),
            ))
            .expect(1)
            .mount(&server)
            .await;
        let client = crate::StellarRpcClient::new(&server.uri()).unwrap();
        let report = crate::operational::OperationalReport {
            latest_ledger: 299,
            close_time_unix: 1_700_000_100,
            close_lag_seconds: 1,
        };
        let observed =
            crate::account::fetch_account_observed_requesting(&client, OWNER, &[], &report, None)
                .await
                .unwrap();
        let adapter = AccountViewAdapter::new(observed.view());
        assert_eq!(observed.balance_stroops().unwrap(), 70_000_000);
        assert_eq!(
            observed.balance_stroops().unwrap(),
            adapter.balance_stroops().unwrap()
        );
        assert_eq!(
            observed
                .unspendable_native_stroops(BASE_RESERVE_STROOPS)
                .unwrap(),
            adapter
                .unspendable_native_stroops(BASE_RESERVE_STROOPS)
                .unwrap()
        );
        assert_eq!(observed.view().balance_stroops().unwrap(), 70_000_000);
        let observation = observed.observation().unwrap();
        assert_eq!(observation.ledger_sequence, 300);
        assert_eq!(observation.close_time_floor_ms, 1_700_000_100_000);
        assert_eq!(observed.view().observation(), None);
        server.verify().await;
        assert_eq!(server.received_requests().await.unwrap().len(), 1);
    }

    pub(crate) fn make_view(balance: &str, subentry_count: u32) -> AccountView {
        AccountView::new(
            "GABC123456789012345678901234567890123456789012345678901234".to_owned(),
            1,
            subentry_count,
            vec![BalanceView::new(
                AssetView::native(),
                balance.to_owned(),
                None,
                "0.0000000".to_owned(),
                "0.0000000".to_owned(),
            )],
            ThresholdsView::new(1, 0, 0, 0),
            vec![],
            None,
            None,
        )
    }

    /// A listed trustline answers `Some(true)`, a requested one without an
    /// entry `Some(false)`, and one the read did not request is unknown.
    #[test]
    fn account_view_adapter_holds_only_listed_trustlines() {
        const ISSUER: &str = "GA5ZSEJYB37JRC5AVCIA5MOP4RHTM335X2KGX3IHOJAPP5RE34K4KZVN";
        let passphrase = stellar_agent_core::profile::caip2::TESTNET_PASSPHRASE;
        let mut view = make_view("100.0000000", 1);
        view.balances.push(BalanceView::new(
            AssetView {
                asset_type: crate::account::AssetType::Native,
                code: Some("USDC".to_owned()),
                issuer: Some(ISSUER.to_owned()),
            },
            "0.0000000".to_owned(),
            None,
            "0.0000000".to_owned(),
            "0.0000000".to_owned(),
        ));
        let adapter = AccountViewAdapter::new(&view);
        assert_eq!(
            adapter.holds_trustline(&format!("USDC:{ISSUER}"), passphrase),
            None
        );
        view.balances.push(BalanceView::new(
            AssetView::credit("USDC", ISSUER),
            "0.0000000".to_owned(),
            Some("100.0000000".to_owned()),
            "0.0000000".to_owned(),
            "0.0000000".to_owned(),
        ));
        let adapter = AccountViewAdapter::new(&view);
        assert_eq!(
            adapter.holds_trustline(&format!("USDC:{ISSUER}"), passphrase),
            Some(true)
        );
        assert_eq!(
            adapter.holds_trustline(&format!("EURC:{ISSUER}"), passphrase),
            None
        );
        assert_eq!(
            view.holds_trustline(&format!("USDC:{ISSUER}"), passphrase),
            Some(true)
        );
        view.requested_trustlines = vec![
            AssetView::credit("USDC", ISSUER),
            AssetView::credit("EURC", ISSUER),
        ];
        let adapter = AccountViewAdapter::new(&view);
        assert_eq!(
            adapter.holds_trustline(&format!("USDC:{ISSUER}"), passphrase),
            Some(true)
        );
        assert_eq!(
            adapter.holds_trustline(&format!("EURC:{ISSUER}"), passphrase),
            Some(false)
        );
        assert_eq!(
            adapter.holds_trustline(&format!("USDT:{ISSUER}"), passphrase),
            None
        );
    }

    /// A read that requests a trustline records it: the listed one answers
    /// `Some(true)` and the absent one `Some(false)`.
    #[tokio::test]
    async fn a_requested_trustline_answers_present_or_absent() {
        use stellar_agent_test_support::xdr_fixtures::{
            account_entry_xdr, account_ledger_key_xdr, trustline_entry_xdr,
            trustline_ledger_key_xdr,
        };
        use wiremock::matchers::method;
        use wiremock::{Mock, MockServer};
        const OWNER: &str = "GAQAA5L65LSYH7CQ3VTJ7F3HHLGCL3DSLAR2Y47263D56MNNGHSQSTVY";
        const ISSUER: &str = "GA5ZSEJYB37JRC5AVCIA5MOP4RHTM335X2KGX3IHOJAPP5RE34K4KZVN";
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .respond_with(stellar_agent_test_support::EchoIdResponder::new(
                serde_json::json!({
                    "entries": [
                        {
                            "key": account_ledger_key_xdr(OWNER),
                            "xdr": account_entry_xdr(OWNER, 70_000_000, 1),
                            "lastModifiedLedgerSeq": 6,
                        },
                        {
                            "key": trustline_ledger_key_xdr(OWNER, "USDC", ISSUER),
                            "xdr": trustline_entry_xdr(OWNER, "USDC", ISSUER, 0),
                            "lastModifiedLedgerSeq": 6,
                        },
                    ],
                    "latestLedger": 300,
                }),
            ))
            .mount(&server)
            .await;
        let client = crate::StellarRpcClient::new(&server.uri()).unwrap();
        let requested = [
            crate::Asset::from_code_and_issuer("USDC", ISSUER).unwrap(),
            crate::Asset::from_code_and_issuer("EURC", ISSUER).unwrap(),
        ];
        let view = crate::fetch_account(&client, OWNER, &requested)
            .await
            .unwrap();
        let passphrase = stellar_agent_core::profile::caip2::TESTNET_PASSPHRASE;
        assert_eq!(
            view.holds_trustline(&format!("USDC:{ISSUER}"), passphrase),
            Some(true)
        );
        assert_eq!(
            view.holds_trustline(&format!("EURC:{ISSUER}"), passphrase),
            Some(false)
        );
        assert_eq!(
            view.holds_trustline(&format!("USDT:{ISSUER}"), passphrase),
            None
        );
    }

    /// The account of `make_view` with `net_sponsoring` and selling liabilities.
    fn encumbered_view(
        balance: i64,
        subentries: u32,
        net_sponsoring: i64,
        selling: i64,
    ) -> AccountView {
        let decimal = |stroops| {
            stellar_agent_core::StellarAmount::from_stroops(stroops).as_xlm_decimal_string()
        };
        let mut view = make_view(&decimal(balance), subentries);
        view.net_sponsoring = net_sponsoring;
        view.balances[0].selling_liabilities = decimal(selling);
        view
    }

    /// The decision of a `minimum_reserve` with `margin` on a native payment
    /// of `amount` without a fee from the account of `view`.
    fn reserve_decision(
        view: &AccountView,
        margin: i64,
        amount: i64,
    ) -> Result<Option<DenyReason>, PolicyError> {
        let tool = tool_descriptor("stellar_pay", ToolValueKind::MovesValue, "stellar:testnet");
        let args = serde_json::json!({
            "asset": "native", "amount_stroops": amount.to_string(), "total_fee_stroops": 0,
        });
        let profile = stellar_agent_core::profile::schema::Profile::builder_testnet(
            "svc", "acct", "n-svc", "n-acct",
        )
        .build();
        let store = PolicyStateStore::new();
        let adapter = AccountViewAdapter::new(view);
        let ctx = EvalContext::new(&tool, &args, "alice", &profile, &store, 1_700_000_000_000)
            .with_value(derive_value_class("stellar_pay", &args))
            .with_account_view(&adapter);
        MinimumReserveCriterion::new(margin).evaluate(&ctx)
    }

    /// `minimum_reserve` without a margin and the balance check before signing
    /// decide alike on sponsored reserves and selling liabilities.
    #[test]
    #[serial_test::serial]
    fn the_reserve_criterion_and_the_balance_check_decide_alike() {
        let sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(sandbox.path());
        const BALANCE: i64 = 100_000_000;
        for (subentries, net_sponsoring, selling, spendable) in [
            // The account sponsors two entries of others.
            (0, 2, 0, 80_000_000),
            // Another account sponsors both of its own entries.
            (2, -2, 0, 90_000_000),
            (0, 0, 7, 89_999_993),
        ] {
            let view = encumbered_view(BALANCE, subentries, net_sponsoring, selling);
            assert_eq!(reserve_decision(&view, 0, spendable).unwrap(), None);
            view.check_native_spendable(spendable).unwrap();
            assert_eq!(
                reserve_decision(&view, 0, spendable + 1).unwrap(),
                Some(DenyReason::MinimumReserveBreached {
                    reserve_required_stroops: i128::from(BALANCE - spendable),
                    balance_stroops: i128::from(BALANCE),
                })
            );
            assert_eq!(
                view.check_native_spendable(spendable + 1)
                    .unwrap_err()
                    .code(),
                "ledger.insufficient_balance"
            );
        }

        // Liabilities do not hide a reserve below zero.
        let oversponsored = encumbered_view(BALANCE, 1, -4, 50_000_000);
        let malformed = encumbered_view(BALANCE, 1, 0, -1);
        for view in [oversponsored, malformed] {
            assert!(matches!(
                reserve_decision(&view, 0, 0),
                Err(PolicyError::CriterionEvaluationFailed { .. })
            ));
            assert!(view.check_native_spendable(0).is_err());
        }

        // The requirement exceeds an `i64` and is not clamped to one.
        let full = encumbered_view(i64::MAX, 0, 0, i64::MAX);
        assert_eq!(
            reserve_decision(&full, 1, 0).unwrap(),
            Some(DenyReason::MinimumReserveBreached {
                reserve_required_stroops: i128::from(i64::MAX) + 10_000_001,
                balance_stroops: i128::from(i64::MAX),
            })
        );
    }

    // ── account_view_adapter_balance_stroops_native_only ─────────────────────

    /// Verifies the adapter reads the first native balance entry correctly.
    #[test]
    fn account_view_adapter_balance_stroops_native_only() {
        let view = make_view("100.0000000", 0);
        let adapter = AccountViewAdapter::new(&view);
        // 100 XLM = 1_000_000_000 stroops.
        assert_eq!(adapter.balance_stroops().unwrap(), 1_000_000_000_i64);
    }

    // ── account_view_adapter_no_native_balance_returns_err ───────────────────

    /// Verifies the adapter returns a typed Err when the balances list is empty.
    #[test]
    fn account_view_adapter_no_native_balance_returns_err() {
        let view = AccountView::new(
            "GABC".to_owned(),
            1,
            0,
            vec![], // no balances at all
            ThresholdsView::new(1, 0, 0, 0),
            vec![],
            None,
            None,
        );
        let adapter = AccountViewAdapter::new(&view);
        let result = adapter.balance_stroops();
        assert!(result.is_err(), "empty balances must return Err");
        let err = result.unwrap_err();
        assert!(
            err.detail.contains("no native balance entry"),
            "error must mention missing entry; got: {}",
            err.detail
        );
    }

    /// Verifies the adapter returns a typed Err when the first balance is non-native.
    #[test]
    fn account_view_adapter_non_native_first_balance_returns_err() {
        let view = AccountView::new(
            "GABC".to_owned(),
            1,
            1,
            vec![BalanceView::new(
                AssetView::credit(
                    "USDC",
                    "GA5ZSEJYB37JRC5AVCIA5MOP4RHTM335X2KGX3IHOJAPP5RE34K4KZVN",
                ),
                "50.0000000".to_owned(),
                Some("1000.0000000".to_owned()),
                "0.0000000".to_owned(),
                "0.0000000".to_owned(),
            )],
            ThresholdsView::new(1, 0, 0, 0),
            vec![],
            None,
            None,
        );
        let adapter = AccountViewAdapter::new(&view);
        let result = adapter.balance_stroops();
        assert!(result.is_err(), "non-native first entry must return Err");
    }

    /// Zero XLM balance round-trips without error.
    #[test]
    fn account_view_adapter_zero_balance_round_trips() {
        let view = make_view("0.0000000", 0);
        let adapter = AccountViewAdapter::new(&view);
        assert_eq!(adapter.balance_stroops().unwrap(), 0_i64);
    }

    // ── account_view_adapter_identity ────────────────────────────────────────

    /// Verifies that the `AccountIdentityView` impl over `AccountViewAdapter`
    /// returns the expected `home_domain` string when the underlying
    /// `AccountView` has the field set.
    ///
    /// Also verifies that `home_domain()` returns `None` when the field is
    /// absent.  `home_domain` lives on `AccountIdentityView`, not
    /// `AccountReservesView`.
    #[test]
    fn account_view_adapter_home_domain_returns_field_via_identity_view() {
        use stellar_agent_core::policy::v1::AccountIdentityView;

        let view_with_domain = AccountView::new(
            "GABC123456789012345678901234567890123456789012345678901234".to_owned(),
            1,
            0,
            vec![BalanceView::new(
                AssetView::native(),
                "50.0000000".to_owned(),
                None,
                "0.0000000".to_owned(),
                "0.0000000".to_owned(),
            )],
            ThresholdsView::new(1, 0, 0, 0),
            vec![],
            Some("circle.com".to_owned()),
            None,
        );
        let adapter = AccountViewAdapter::new(&view_with_domain);
        assert_eq!(
            adapter.home_domain().as_deref(),
            Some("circle.com"),
            "home_domain must be surfaced via AccountIdentityView::home_domain"
        );
        assert_eq!(
            adapter.account_id(),
            "GABC123456789012345678901234567890123456789012345678901234",
            "account_id must be surfaced via AccountIdentityView::account_id"
        );

        // Verify None round-trips.
        let view_no_domain = make_view("10.0000000", 0);
        let adapter_no_domain = AccountViewAdapter::new(&view_no_domain);
        assert!(
            adapter_no_domain.home_domain().is_none(),
            "None home_domain must return None from AccountIdentityView::home_domain"
        );
    }
}
