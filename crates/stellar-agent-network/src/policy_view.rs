//! Supplies policy reserve and identity views from [`AccountView`].
//!
//! [`AccountViewAdapter`] implements [`AccountReservesView`] and
//! [`AccountIdentityView`], defined in the `stellar-agent-core` dependency.
//! CLI and MCP depend on this crate and share the adapter;
//! `stellar_agent_mcp::policy_adapter` re-exports it.
//!
//! Supply reserve and identity views through `EvalContext.account_view` and
//! `EvalContext.identity_view`, respectively. Dispatch sites select the views
//! appropriate to their evaluation.
//!
//! When evaluated, `home_domain_resolved` requires an identity view or returns
//! `PolicyError::CriterionEvaluationFailed`. The `minimum_reserve` criterion
//! returns that error for an absent reserve view only after its provisional
//! evaluation and value-classification checks allow evaluation to reach the lookup.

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

/// The engine, the verified signed policy and the installation's enablement
/// a protected write is evaluated and authorized under.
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
    /// The policy decision the submission's audit rows carry.
    ///
    /// The arms are those of the MCP server's dispatch outcome: an allow
    /// records `Allow`, an approval requirement records `RequireApproval`.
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

/// What a protected policy evaluation decided and sized.
pub struct ProtectedEvaluation {
    /// The decision the write proceeds under.
    pub verdict: ProtectedVerdict,
    /// The provenance-bearing decision; its value effects are the
    /// recorder's legs.
    pub decision: ProtectedDecision,
}

/// A hydrated evaluator and its V1 rule view when present.
pub struct LoadedPolicyEngine {
    /// Evaluator for the selected policy.
    pub engine: Arc<dyn PolicyEngine>,
    /// The signed policy behind a V1 engine, for the floor, the digest and the
    /// contract transfer cap.
    pub verified: Option<VerifiedPolicy>,
}

/// The descriptor of a CLI tool gated or accounted on `chain_id`.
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
/// The full-mode argument maps, and those of `pay --build-only` and
/// `claim --build-only`, carry the unsigned envelope's total fee, the value
/// `minimum_reserve` adds to the debit. The decoder of a staged
/// envelope writes the same key with the same type.
#[must_use]
pub fn with_total_fee(
    mut args: serde_json::Map<String, serde_json::Value>,
    fee: u32,
) -> serde_json::Value {
    args.insert("total_fee_stroops".to_owned(), serde_json::Value::from(fee));
    serde_json::Value::Object(args)
}

/// Uses the original asset spelling, complete destination and resolved base units.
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

// ─────────────────────────────────────────────────────────────────────────────
// AccountViewAdapter
// ─────────────────────────────────────────────────────────────────────────────

/// Adapts an [`AccountView`] reference to the
/// [`AccountReservesView`] trait expected by the minimum-reserve criterion.
///
/// Wrap an `&AccountView` in `AccountViewAdapter::new` and pass it as
/// `Some(&adapter)` for `EvalContext.account_view` when the minimum-reserve
/// criterion is active.  The caller must have already fetched the
/// `AccountView` from the network before constructing the context.
///
/// # Per-call-site wiring
///
/// The actual call-site population (MCP tool handlers and CLI commands
/// constructing this adapter and passing it in) is a separate concern.  See
/// the module-level note.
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
/// assert_eq!(adapter.reserves_stroops(BASE_RESERVE_STROOPS), 25_000_000);
/// let stroops = adapter.balance_stroops();
/// assert!(stroops.is_ok());
/// assert_eq!(stroops.unwrap(), 1_000_000_000); // 100 XLM in stroops
/// ```
pub struct AccountViewAdapter<'a>(&'a AccountView);

impl<'a> AccountViewAdapter<'a> {
    /// Constructs a new adapter wrapping the given account view reference.
    ///
    /// # Examples
    ///
    /// ```
    /// use stellar_agent_network::policy_view::AccountViewAdapter;
    /// use stellar_agent_network::{AccountView, AssetView, BalanceView, ThresholdsView};
    ///
    /// let view = AccountView::new(
    ///     "GABC".to_owned(),
    ///     1,
    ///     0,
    ///     vec![BalanceView::new(
    ///         AssetView::native(),
    ///         "10.0000000".to_owned(),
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
    /// ```
    #[must_use]
    pub fn new(view: &'a AccountView) -> Self {
        Self(view)
    }
}

impl AccountReservesView for AccountViewAdapter<'_> {
    /// Delegates to [`AccountView::reserves_stroops`], which computes
    /// `(2 + subentry_count) * base_reserve_stroops` with saturating arithmetic.
    fn reserves_stroops(&self, base_reserve_stroops: i64) -> i64 {
        self.0.reserves_stroops(base_reserve_stroops)
    }

    /// Returns the native XLM balance in stroops from the first native entry
    /// in `AccountView.balances`.
    ///
    /// # Errors
    ///
    /// - Returns [`AccountReserveLookupError`] with detail `"no native balance
    ///   entry"` if `balances` is empty or if the first entry is not a native
    ///   XLM entry.
    /// - Returns [`AccountReserveLookupError`] with the parse error detail if
    ///   `BalanceView::balance_stroops()` fails (malformed balance string or
    ///   negative value).
    fn balance_stroops(&self) -> Result<i64, AccountReserveLookupError> {
        self.0
            .balances
            .first()
            .filter(|b| b.asset.asset_type == crate::account::AssetType::Native)
            .ok_or_else(|| AccountReserveLookupError {
                detail: "no native balance entry".to_owned(),
            })
            .and_then(|b| {
                b.balance_stroops().map_err(|e| AccountReserveLookupError {
                    detail: e.to_string(),
                })
            })
    }

    /// `Some(true)` when a non-native entry of `AccountView.balances` is
    /// `asset`, `Some(false)` when the read requested `asset` and listed no
    /// entry for it, and `None` otherwise.
    ///
    /// The view lists only the trustlines its read requested, so an asset
    /// the read did not request is unknown.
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

/// An owned account view, the form an
/// [`ObservedAccount`](stellar_agent_core::policy::v1::ObservedAccount) keeps
/// after one live read. Each fact delegates to [`AccountViewAdapter`].
impl AccountReservesView for AccountView {
    fn reserves_stroops(&self, base_reserve_stroops: i64) -> i64 {
        AccountViewAdapter(self).reserves_stroops(base_reserve_stroops)
    }

    fn balance_stroops(&self) -> Result<i64, AccountReserveLookupError> {
        AccountViewAdapter(self).balance_stroops()
    }

    fn holds_trustline(&self, asset: &str, network_passphrase: &str) -> Option<bool> {
        AccountViewAdapter(self).holds_trustline(asset, network_passphrase)
    }
}

impl AccountIdentityView for AccountViewAdapter<'_> {
    /// Clones [`AccountView::home_domain`], whose documentation defines the
    /// RPC projection contract.
    fn home_domain(&self) -> Option<String> {
        self.0.home_domain.clone()
    }

    /// Returns the account's G-strkey.
    ///
    /// Delegates to `AccountView.account_id`.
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
            crate::account::fetch_account_observed_requesting(&client, OWNER, &[], &report)
                .await
                .unwrap();
        let adapter = AccountViewAdapter::new(observed.view());
        assert_eq!(observed.balance_stroops().unwrap(), 70_000_000);
        assert_eq!(
            observed.balance_stroops().unwrap(),
            adapter.balance_stroops().unwrap()
        );
        assert_eq!(
            observed.reserves_stroops(BASE_RESERVE_STROOPS),
            adapter.reserves_stroops(BASE_RESERVE_STROOPS)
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

    // ── account_view_adapter_reserves_stroops_passes_through ─────────────────

    /// Verifies that `AccountViewAdapter::reserves_stroops` passes the call
    /// through to `AccountView::reserves_stroops` unchanged.
    #[test]
    fn account_view_adapter_reserves_stroops_passes_through() {
        let view = make_view("100.0000000", 5);
        let adapter = AccountViewAdapter::new(&view);
        // (2 + 5) * 5_000_000 = 35_000_000
        assert_eq!(adapter.reserves_stroops(BASE_RESERVE_STROOPS), 35_000_000);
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
