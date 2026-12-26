//! `stellar_sep24_interactive_url` MCP tool: SEP-24 interactive hand-off.
//!
//! Resolves the anchor's `TRANSFER_SERVER_SEP0024` (from stellar.toml or a
//! direct input), obtains a SEP-10/-45 Bearer JWT, and POSTs to
//! `{transfer_server_sep0024}/transactions/{deposit|withdraw}/interactive`.
//!
//! Returns the interactive URL + transaction ID + a hand-off note for the
//! operator.  The URL is HTTPS without a user name or password; the note names
//! its host when the host is outside the anchor's domain.
//!
//! # No KYC field transmission
//!
//! This tool transmits ONLY non-PII params (`asset_code`, `asset_issuer?`,
//! `account?`, `amount?`, `lang?`, `claimable_balance_supported?`).  No
//! SEP-9 KYC field surface exists in this tool.
//!
//! # Hand-off only
//!
//! The tool returns the URL for the operator/host to open in a secure browser
//! context.  The wallet NEVER opens/scrapes/follows the URL.
//!
//! This is a deliberate divergence from `sep-0024.md:824` ("wallet should open
//! a popup browser window"): for an autonomous self-custodial wallet the
//! operator/host owns the browser context (mirrors the `stellar_sep7_parse_uri`
//! parse-only precedent).
//!
//! # SEP-24 reference
//!
//! `sep-0024.md:509-534` (request) + `sep-0024.md:839-853` (response).

use rmcp::{
    handler::server::wrapper::Parameters,
    model::{CallToolResult, ContentBlock},
    schemars, serde, tool, tool_router,
};
use serde_json::json;
use stellar_agent_mcp_macros::mcp_tool_router;

use stellar_agent_anchor::{Sep24Operation, Sep24Params, start_sep24_interactive};
use stellar_agent_core::amount::AnchorAmount;
use stellar_agent_core::profile::caip2::Caip2;

use crate::server::WalletServer;
use crate::tools::sep6_deposit_info::{anchor_error_to_wire, resolve_transfer_server};

// ─────────────────────────────────────────────────────────────────────────────
// Argument type
// ─────────────────────────────────────────────────────────────────────────────

/// Arguments for the `stellar_sep24_interactive_url` MCP tool.
///
/// # Privacy posture
///
/// This struct has NO SEP-9 KYC field.  Adding any field from `sep-0009.md`
/// is FORBIDDEN without a dedicated security re-review.
#[derive(Debug, serde::Deserialize, schemars::JsonSchema)]
#[serde(crate = "rmcp::serde")]
pub(super) struct Sep24InteractiveUrlArgs {
    /// CAIP-2 chain identifier (e.g. `"stellar:testnet"`).
    chain_id: String,

    /// The anchor domain to resolve `TRANSFER_SERVER_SEP0024` from (e.g.
    /// `"testanchor.stellar.org"`).
    ///
    /// Takes precedence if `transfer_server_sep0024` is also given.
    #[serde(default)]
    anchor_domain: Option<String>,

    /// A directly-supplied `TRANSFER_SERVER_SEP0024` URL (HTTPS required).
    ///
    /// Used when `anchor_domain` is omitted.
    #[serde(default)]
    transfer_server_sep0024: Option<String>,

    /// The operation type: `"deposit"` or `"withdraw"`.
    operation: String,

    /// The Stellar asset code (required).
    asset_code: String,

    /// The Stellar asset issuer G-strkey (optional).
    #[serde(default)]
    asset_issuer: Option<String>,

    /// The classic, contract, or muxed account ID (optional).
    ///
    /// Per `sep-0024.md:527`.
    #[serde(default)]
    account: Option<String>,

    /// Optional pre-fill hint for the anchor's interactive UI.
    ///
    /// Maps to the SEP-24 wire parameter `amount` (`sep-0024.md:525`).
    /// Supply a positive decimal string denominated in `asset_code` units
    /// (e.g. `"100.50"` for 100.50 USDC, `"100"` for a round fiat amount).  If
    /// omitted, the anchor collects the amount in its interactive flow.
    ///
    /// Typed as [`AnchorAmount`] which validates the decimal string without
    /// imposing XLM-stroop semantics.  The type rejects negatives, scientific
    /// notation, multiple dots, leading/trailing dots, zero, over-long strings,
    /// and over-precision strings (cap: [`stellar_agent_core::amount::ANCHOR_AMOUNT_MAX_DECIMAL_PLACES`]
    /// decimal places).
    ///
    /// The MCP schema field is `deposit_hint`; the form parameter sent to the
    /// anchor is `amount`. See
    /// [`AnchorAmount`] for the distinction from
    /// [`stellar_agent_core::amount::McpAmountArgument`] (which forces 7-decimal
    /// XLM semantics).
    #[serde(default)]
    deposit_hint: Option<AnchorAmount>,

    /// The language code (optional, RFC 4646).
    #[serde(default)]
    lang: Option<String>,

    /// Whether the client supports receiving deposit transactions as a
    /// claimable balance (optional).
    ///
    /// The form parameter sent to the anchor is `claimable_balance_supported`.
    ///
    /// Per `sep-0024.md:533`.
    #[serde(default)]
    claimable_balances_ok: Option<bool>,

    /// SEP-10 or SEP-45 Bearer JWT obtained from the anchor's web-auth flow.
    ///
    /// Required for authenticated anchor endpoints.  Never logged.
    jwt: String,
}

// ─────────────────────────────────────────────────────────────────────────────
// Tool router impl block
// ─────────────────────────────────────────────────────────────────────────────

/// SEP-24 interactive deposit/withdraw URL retrieval.
///
/// Implements `stellar_sep24_interactive_url`.  No KYC fields are transmitted.
/// Returns the URL for browser hand-off; the wallet never opens/follows it.
#[mcp_tool_router]
#[tool_router(router = sep24_interactive_url_tool_router, vis = "pub(crate)")]
impl WalletServer {
    #[mcp_tool_item(
        name = "stellar_sep24_interactive_url",
        destructive_hint = false,
        read_only_hint = false,
        chain_id_required = true
    )]
    #[tool(
        name = "stellar_sep24_interactive_url",
        description = "Initiate a SEP-24 interactive deposit or withdraw session with an anchor. \
                       Inputs: chain_id, anchor_domain OR transfer_server_sep0024 (direct URL), \
                       operation ('deposit' or 'withdraw'), asset_code, asset_issuer?, \
                       account?, deposit_hint?, lang?, claimable_balances_ok?, jwt (Bearer token). \
                       Returns: interactive_url, transaction_id, handoff_note. \
                       interactive_url is HTTPS and carries no user name or password; any other address \
                       refuses with anchor.sep24_invalid_interactive_url. \
                       Its host can be outside the anchor's domain: handoff_note then names the host. \
                       Show handoff_note to the person before they open the URL. \
                       This wallet NEVER opens/scrapes/follows the interactive URL (browser hand-off only). \
                       NEVER transmits SEP-9 KYC fields (privacy posture). \
                       No approval route: a policy that requires approval refuses with \
                       policy.approval_required_unsupported before any request. \
                       read_only_hint=false (accesses JWT Bearer token); destructive_hint=false.",
        annotations(read_only_hint = false, destructive_hint = false)
    )]
    pub(super) async fn stellar_sep24_interactive_url(
        &self,
        Parameters(args): Parameters<Sep24InteractiveUrlArgs>,
    ) -> Result<CallToolResult, rmcp::ErrorData> {
        // The policy gate sees only non-secret fields; the JWT stays out.
        let args_value = json!({
            "chain_id": &args.chain_id,
            "operation": &args.operation,
            "asset_code": &args.asset_code,
            "has_anchor_domain": args.anchor_domain.is_some(),
            "has_transfer_server_sep0024": args.transfer_server_sep0024.is_some(),
        });
        // The session acts with the caller's token and the tool has no approval
        // route, so a RequireApproval verdict refuses before any request.
        match self
            .dispatch_gate("stellar_sep24_interactive_url", &args_value, &args.chain_id)
            .await
        {
            Ok(crate::tools::common::DispatchOutcome::Allow(_)) => {}
            Ok(crate::tools::common::DispatchOutcome::RequireApproval(_)) => {
                return Ok(crate::tools::common::single_shot_require_approval_error());
            }
            Err(e) => return e.into_result(),
        }

        // Parse operation. A caller-supplied value outside the two accepted
        // operations is a business refusal, not a JSON-RPC protocol fault.
        let operation = match args.operation.as_str() {
            "deposit" => Sep24Operation::Deposit,
            "withdraw" => Sep24Operation::Withdraw,
            _ => {
                return Ok(crate::tools::common::business_error_result(
                    "sep24.invalid_operation",
                    "operation must be 'deposit' or 'withdraw'",
                ));
            }
        };

        if let Err(error) = self.admit_own_rule("stellar_sep24_interactive_url") {
            return error.into_result();
        }
        let (transfer_server_sep0024, anchor_domain_str, anchor_network_passphrase) =
            match resolve_transfer_server(
                args.anchor_domain.as_deref(),
                args.transfer_server_sep0024.as_deref(),
                "TRANSFER_SERVER_SEP0024",
                "transfer_server_sep0024",
                |sep1| sep1.transfer_server_sep0024.take(),
            )
            .await
            {
                Ok(resolved) => resolved,
                Err(e) => {
                    let (code, detail) = anchor_error_to_wire(&e);
                    return Ok(crate::tools::common::business_error_result(code, detail));
                }
            };
        // The dispatch gate above matched `chain_id` to the profile's chain.
        if let Err(result) = validate_sep24_chain_binding(
            &args.chain_id,
            &self.security_profile().chain_id,
            anchor_network_passphrase.as_deref(),
        ) {
            return Ok(result);
        }

        // Build SEP-24 params: ONLY non-PII fields.
        // deposit_hint (AnchorAmount) maps to the SEP-24 wire `amount` parameter.
        let params = Sep24Params {
            asset_code: args.asset_code.clone(),
            asset_issuer: args.asset_issuer.clone(),
            account: args.account.clone(),
            amount: args
                .deposit_hint
                .as_ref()
                .map(AnchorAmount::as_str)
                .map(str::to_owned),
            lang: args.lang.clone(),
            claimable_balance_supported: args.claimable_balances_ok,
        };

        let result = match start_sep24_interactive(
            &transfer_server_sep0024,
            anchor_domain_str.as_deref(),
            operation,
            &params,
            &args.jwt,
        )
        .await
        {
            Ok(result) => result,
            Err(e) => {
                let (code, detail) = anchor_error_to_wire(&e);
                return Ok(crate::tools::common::business_error_result(code, detail));
            }
        };

        let output = json!({
            "interactive_url": result.interactive_url,
            "transaction_id": result.transaction_id,
            "handoff_note": result.handoff_note,
            "will_auto_open": false,
            "operation": args.operation,
            "asset_code": args.asset_code,
        });

        let envelope = stellar_agent_core::envelope::Envelope::ok(output);
        let json_str = envelope
            .to_json_pretty()
            .unwrap_or_else(|_| String::from("{}"));
        Ok(CallToolResult::success(vec![ContentBlock::text(json_str)]))
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// Helpers
// ─────────────────────────────────────────────────────────────────────────────

/// Validates the resolved anchor's network passphrase against the requested
/// chain, `requested_chain` parsed from the caller's `chain_id`.
///
/// Returns `Err(result)` with a ready-to-return business-error `CallToolResult`
/// on an anchor/chain network mismatch (never a JSON-RPC protocol error).
fn validate_sep24_chain_binding(
    chain_id: &str,
    requested_chain: &Caip2,
    anchor_network_passphrase: Option<&str>,
) -> Result<(), CallToolResult> {
    let Some(anchor_passphrase) = anchor_network_passphrase else {
        return Ok(());
    };
    let expected = requested_chain.network_passphrase();
    if anchor_passphrase != expected {
        return Err(crate::tools::common::business_error_result(
            "sep24.chain_anchor_network_mismatch",
            format!(
                "chain_id {chain_id:?} expects network passphrase {expected:?}, \
                 anchor declared {anchor_passphrase:?}"
            ),
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    #![allow(
        clippy::panic,
        clippy::expect_used,
        clippy::unwrap_used,
        reason = "test-only failure path"
    )]

    use super::*;
    use crate::tools::sep43_effects::tests::{Fixture, rate, rule};

    #[test]
    fn the_schema_offers_the_deposit_hint_and_claimable_balances_fields() {
        let tool = WalletServer::all_registered_tools()
            .into_iter()
            .find(|tool| tool.name == "stellar_sep24_interactive_url")
            .unwrap();
        for field in ["deposit_hint", "claimable_balances_ok"] {
            assert!(
                tool.input_schema["properties"].get(field).is_some(),
                "{field}"
            );
        }
    }

    #[tokio::test]
    #[serial_test::serial(keyring)]
    #[serial_test::serial]
    async fn operation_marker_is_not_echoed() {
        let fx = Fixture::new(vec![rule(
            "stellar_sep24_interactive_url",
            vec![rate(1)],
            false,
        )])
        .await;
        let args: Sep24InteractiveUrlArgs = serde_json::from_value(serde_json::json!({
            "chain_id": "stellar:testnet",
            "operation": "CREDMARKER7",
            "asset_code": "USDC",
            "jwt": "fixture-token"
        }))
        .unwrap();
        let result = fx
            .server
            .stellar_sep24_interactive_url(Parameters(args))
            .await
            .unwrap();
        crate::tools::message_signing_tests::assert_refusal(&result, "sep24.invalid_operation");
        let json = serde_json::to_string(&result).unwrap();
        assert!(!json.contains("CREDMARKER7"));
        assert!(json.contains("operation must be 'deposit' or 'withdraw'"));
        assert_eq!(fx.usage("rate_limit").1, 0);
    }

    /// With `max_calls = 1` a session whose transfer server does not resolve
    /// stays counted, and the next call refuses before the resolution.
    #[tokio::test]
    #[serial_test::serial(keyring)]
    #[serial_test::serial]
    async fn a_failed_session_fills_the_rate_limit() {
        let fx = Fixture::new(vec![rule(
            "stellar_sep24_interactive_url",
            vec![rate(1)],
            false,
        )])
        .await;
        for code in ["anchor.invalid_domain", "policy.deny.rate_limit_exceeded"] {
            let args = serde_json::from_value(serde_json::json!({
                "chain_id": "stellar:testnet",
                "operation": "deposit",
                "asset_code": "USDC",
                "jwt": "fixture-token"
            }))
            .unwrap();
            let result = fx
                .server
                .stellar_sep24_interactive_url(Parameters(args))
                .await
                .unwrap();
            crate::tools::message_signing_tests::assert_refusal(&result, code);
            assert_eq!(fx.usage("rate_limit").1, 1, "{code}");
        }
    }

    /// Without an anchor domain or a direct URL the refusal names the argument
    /// that supplies the transfer server.
    #[tokio::test]
    #[serial_test::serial(keyring)]
    #[serial_test::serial]
    async fn a_missing_transfer_server_names_its_argument() {
        stellar_agent_test_support::keyring_mock::install().unwrap();
        let fixture = crate::tools::message_signing_tests::Fixture::new();
        let args: Sep24InteractiveUrlArgs = serde_json::from_value(serde_json::json!({
            "chain_id": "stellar:testnet",
            "operation": "deposit",
            "asset_code": "USDC",
            "jwt": "fixture-token"
        }))
        .unwrap();
        let result = fixture
            .server()
            .stellar_sep24_interactive_url(Parameters(args))
            .await
            .unwrap();
        let (code, message, _text) = crate::tools::common::assert_business_envelope(&result);
        assert_eq!(code, "anchor.invalid_domain");
        assert_eq!(
            message,
            "either anchor_domain or transfer_server_sep0024 must be provided"
        );
    }

    /// A direct transfer server URL is used as given, so a non-HTTPS URL is
    /// refused by the anchor's URL guard before any request.
    #[tokio::test]
    #[serial_test::serial(keyring)]
    #[serial_test::serial]
    async fn a_direct_transfer_server_reaches_the_https_guard() {
        stellar_agent_test_support::keyring_mock::install().unwrap();
        let fixture = crate::tools::message_signing_tests::Fixture::new();
        let args: Sep24InteractiveUrlArgs = serde_json::from_value(serde_json::json!({
            "chain_id": "stellar:testnet",
            "transfer_server_sep0024": "http://example.invalid",
            "operation": "deposit",
            "asset_code": "USDC",
            "jwt": "fixture-token"
        }))
        .unwrap();
        let result = fixture
            .server()
            .stellar_sep24_interactive_url(Parameters(args))
            .await
            .unwrap();
        let (code, message, _text) = crate::tools::common::assert_business_envelope(&result);
        assert_eq!(code, "anchor.invalid_direct_url");
        assert_eq!(message, "transfer server URL must use https://");
    }

    /// The policy verdict precedes the operation and the anchor: each call here
    /// also fails a later check, whose code an allowed call reports. The test
    /// above allows the direct URL.
    #[tokio::test]
    #[serial_test::serial(keyring)]
    #[serial_test::serial]
    async fn a_policy_refusal_precedes_the_anchor_checks() {
        use crate::tools::{
            common::{assert_business_envelope, tests::MockPolicyEngine},
            message_signing_tests::{Fixture, assert_refusal},
            vault::shared_step_tests::RequireApprovalEngine,
        };
        use std::sync::Arc;
        use stellar_agent_core::policy::{Decision, DenyReason};

        stellar_agent_test_support::keyring_mock::install().unwrap();
        let fixture = Fixture::new();
        let allow = fixture.server();
        let mut ask = fixture.server();
        ask.policy_engine = Arc::new(RequireApprovalEngine);
        let mut deny = fixture.server();
        deny.policy_engine = Arc::new(MockPolicyEngine::returns(Ok(Decision::Deny(
            DenyReason::NoMatchingRule,
        ))));
        let approval = "policy.approval_required_unsupported";
        let denied = "policy.deny.no_matching_rule";
        let direct = ("transfer_server_sep0024", "http://example.invalid");
        let domain = ("anchor_domain", "bad/domain");
        for (server, operation, (field, anchor), code) in [
            (&ask, "deposit", direct, approval),
            (&deny, "deposit", direct, denied),
            (&allow, "deposit", domain, "anchor.fetch_failed"),
            (&ask, "deposit", domain, approval),
            (&deny, "deposit", domain, denied),
            (&ask, "unknown", direct, approval),
        ] {
            let args = serde_json::from_value(serde_json::json!({
                "chain_id": "stellar:testnet",
                field: anchor,
                "operation": operation,
                "asset_code": "USDC",
                "jwt": "fixture-token"
            }))
            .unwrap();
            let result = server
                .stellar_sep24_interactive_url(Parameters(args))
                .await
                .unwrap();
            assert_refusal(&result, code);
            if code == approval {
                let (_, message, _) = assert_business_envelope(&result);
                assert!(message.contains("no approval route"), "{message}");
                assert!(!message.contains("signing"), "{message}");
            }
        }
    }

    use stellar_agent_core::amount::AnchorAmount;

    // ── AnchorAmount integration in Sep24InteractiveUrlArgs ──────────────────

    /// A valid `deposit_hint` deserialises to `Some(AnchorAmount)`.
    #[test]
    fn sep24_args_deposit_hint_valid_deserialises() {
        let json = serde_json::json!({
            "chain_id": "stellar:testnet",
            "anchor_domain": "testanchor.stellar.org",
            "operation": "deposit",
            "asset_code": "USDC",
            "jwt": "eyJtest"
        });
        // Without deposit_hint: should give None.
        let args: Sep24InteractiveUrlArgs =
            serde_json::from_value(json).expect("missing deposit_hint should give None");
        assert!(
            args.deposit_hint.is_none(),
            "absent deposit_hint must be None"
        );
    }

    /// A valid `deposit_hint` value `"100.50"` deserialises to `Some`.
    #[test]
    fn sep24_args_deposit_hint_valid_value_deserialises_to_some() {
        let json = serde_json::json!({
            "chain_id": "stellar:testnet",
            "anchor_domain": "testanchor.stellar.org",
            "operation": "deposit",
            "asset_code": "USDC",
            "deposit_hint": "100.50",
            "jwt": "eyJtest"
        });
        let args: Sep24InteractiveUrlArgs =
            serde_json::from_value(json).expect("valid deposit_hint must deserialise");
        let hint = args.deposit_hint.expect("deposit_hint must be Some");
        assert_eq!(
            hint.as_str(),
            "100.50",
            "deposit_hint must carry the validated value"
        );
    }

    /// An invalid `deposit_hint` value produces a deserialisation error.
    #[test]
    fn sep24_args_deposit_hint_invalid_is_error() {
        // "-5" is rejected by AnchorAmount::parse (leading sign).
        let json = serde_json::json!({
            "chain_id": "stellar:testnet",
            "anchor_domain": "testanchor.stellar.org",
            "operation": "deposit",
            "asset_code": "USDC",
            "deposit_hint": "-5",
            "jwt": "eyJtest"
        });
        let err = serde_json::from_value::<Sep24InteractiveUrlArgs>(json)
            .expect_err("invalid deposit_hint must fail deserialisation");
        assert!(
            err.to_string().contains("leading sign"),
            "error must cite the leading-sign rejection; got: {err}"
        );
    }

    /// Wire mapping: `deposit_hint.as_str()` produces the string passed to `Sep24Params.amount`.
    #[test]
    fn sep24_deposit_hint_as_str_is_wire_amount() {
        let a = AnchorAmount::parse("99.99").expect("99.99 should parse");
        // Verify the mapping logic used in the tool handler produces the right string.
        // Some(&a) → None/Some branch is exercised via the option variant; here we
        // test the wire form directly using the same mapping pattern as the handler.
        let hint: Option<AnchorAmount> = Some(a);
        let wire_amount: Option<String> =
            hint.as_ref().map(AnchorAmount::as_str).map(str::to_owned);
        assert_eq!(wire_amount.as_deref(), Some("99.99"));
    }

    // ── chain binding tests ──────────────────────────────────────────────────

    #[test]
    fn sep24_chain_binding_allows_matching_anchor_network() {
        let result = validate_sep24_chain_binding(
            "stellar:testnet",
            &Caip2::Testnet,
            Some("Test SDF Network ; September 2015"),
        );

        assert!(
            result.is_ok(),
            "matching testnet chain_id and anchor passphrase must pass"
        );
    }

    #[test]
    fn sep24_chain_binding_rejects_testnet_chain_with_mainnet_anchor() {
        let result = match validate_sep24_chain_binding(
            "stellar:testnet",
            &Caip2::Testnet,
            Some("Public Global Stellar Network ; September 2015"),
        ) {
            Ok(()) => panic!("mainnet anchor passphrase must not satisfy stellar:testnet"),
            Err(result) => result,
        };

        let (code, _message, _text) = crate::tools::common::assert_business_envelope(&result);
        assert_eq!(
            code, "sep24.chain_anchor_network_mismatch",
            "mismatch must produce the typed SEP-24 chain-binding business error"
        );
    }
}
