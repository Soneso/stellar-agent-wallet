//! `stellar_sep24_interactive_url` MCP tool: SEP-24 interactive hand-off.
//!
//! Resolves the anchor's `TRANSFER_SERVER_SEP0024` (from stellar.toml or a
//! direct input) and POSTs with the SEP-10/-45 Bearer JWT of the call to
//! `{transfer_server_sep0024}/transactions/{deposit|withdraw}/interactive`.
//!
//! Returns the interactive URL + transaction ID + a hand-off note for the
//! operator.  The URL is HTTPS without a user name or password; the note names
//! its host when the host is outside the anchor's domain.  `warnings` says when
//! the network of the anchor could not be checked; an anchor that declares
//! another network than the profile's is refused before the session starts.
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

use stellar_agent_anchor::{
    Sep24InteractiveResult, Sep24Operation, Sep24Params, start_sep24_interactive,
};
use stellar_agent_core::amount::AnchorAmount;
use stellar_agent_network::counterparty::{CounterpartyError, fetch::fetch_stellar_toml};

use super::help;
use crate::server::WalletServer;
use crate::tools::sep6_deposit_info::{
    anchor_refusal, check_transfer_server, resolve_transfer_server,
};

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
    #[doc = help::chain_id!()]
    chain_id: String,

    #[doc = help::anchor_domain!()]
    #[serde(default)]
    anchor_domain: Option<String>,

    /// HTTPS address of the anchor's `TRANSFER_SERVER_SEP0024`, when you have no domain.
    #[serde(default)]
    transfer_server_sep0024: Option<String>,

    /// `deposit` to get the asset on Stellar, or `withdraw` to pay it out.
    operation: String,

    /// Code of the asset on Stellar, for example `USDC`.
    asset_code: String,

    /// G address of the issuer. May be missing when the anchor has one asset of this code.
    #[serde(default)]
    asset_issuer: Option<String>,

    #[doc = "G, M or C address on Stellar that receives the deposit or sends the withdrawal. May \
        be missing: then the anchor asks."]
    #[serde(default)]
    account: Option<String>,

    // The anchor receives it as the form field `amount`. `AnchorAmount` checks it, because the
    // amounts of the anchor can have other decimals than Stellar.
    #[doc = "Amount that the anchor's page shows at first, for a withdrawal too: a positive \
        decimal number in whole units, `100.50`, without unit or sign. May be missing."]
    #[serde(default)]
    deposit_hint: Option<AnchorAmount>,

    #[doc = help::language!()]
    #[serde(default)]
    lang: Option<String>,

    // The anchor receives it as the form field `claimable_balance_supported`.
    #[doc = "`true` lets the anchor pay the deposit as a claimable balance, which stellar_claim \
        collects. May be missing."]
    #[serde(default)]
    claimable_balances_ok: Option<bool>,

    // The wallet never logs it.
    #[doc = "Token of a sign-in at this anchor (SEP-10 or SEP-45), which comes with the owner's \
        order: no tool of this wallet returns it. It is secret, so never repeat it."]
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
        description = concat!(
            "Start a deposit or withdrawal at an anchor and get the web page where the owner \
            finishes it (SEP-24). No money moves in this call. Give the owner handoff_note and \
            then interactive_url; never open the page or fill in personal data yourself. Keep \
            transaction_id: it is the anchor's own id, not a transaction hash. A withdrawal later \
            needs a payment to the anchor: take its recipient and memo from the owner and use \
            stellar_pay. ",
            help::anchor_network!(),
            " ",
            help::no_approval_route!(),
        ),
        annotations(read_only_hint = false, destructive_hint = false)
    )]
    pub(super) async fn stellar_sep24_interactive_url(
        &self,
        Parameters(args): Parameters<Sep24InteractiveUrlArgs>,
    ) -> Result<CallToolResult, rmcp::ErrorData> {
        self.sep24_interactive_url_with(args, fetch_stellar_toml)
            .await
    }
}

impl WalletServer {
    /// Runs the tool with the caller's stellar.toml fetch; production supplies
    /// [`fetch_stellar_toml`].
    async fn sep24_interactive_url_with(
        &self,
        args: Sep24InteractiveUrlArgs,
        fetch: impl AsyncFnOnce(&str) -> Result<String, CounterpartyError>,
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

        let input = match check_transfer_server(
            args.anchor_domain.as_deref(),
            args.transfer_server_sep0024.as_deref(),
            "transfer_server_sep0024",
        ) {
            Ok(input) => input,
            Err(refusal) => return Ok(refusal),
        };

        if let Err(error) = self.admit_own_rule("stellar_sep24_interactive_url") {
            return error.into_result();
        }
        // The dispatch gate above matched `chain_id` to the profile's chain.
        let server = match resolve_transfer_server(
            input,
            self.security_profile().chain_id,
            "TRANSFER_SERVER_SEP0024",
            |sep1| sep1.transfer_server_sep0024.take(),
            fetch,
        )
        .await
        {
            Ok(server) => server,
            Err(refusal) => return Ok(refusal),
        };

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
            &server.url,
            server.anchor_domain.as_deref(),
            operation,
            &params,
            &args.jwt,
        )
        .await
        {
            Ok(result) => result,
            Err(error) => return Ok(anchor_refusal(&error)),
        };

        let output =
            build_sep24_output(&result, &args.operation, &args.asset_code, &server.warnings);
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

/// Builds the JSON output of a started session. `warnings` is always an array,
/// empty when the anchor declares the chain of the call.
fn build_sep24_output(
    result: &Sep24InteractiveResult,
    operation: &str,
    asset_code: &str,
    warnings: &[String],
) -> serde_json::Value {
    json!({
        "interactive_url": result.interactive_url,
        "transaction_id": result.transaction_id,
        "handoff_note": result.handoff_note,
        "will_auto_open": false,
        "operation": operation,
        "asset_code": asset_code,
        "warnings": warnings,
    })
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
    use crate::tools::common::assert_business_envelope;
    use crate::tools::message_signing_tests::assert_refusal;
    use crate::tools::sep6_deposit_info::tests::{ANCHOR, anchor_toml};
    use crate::tools::sep43_effects::tests::{Fixture, rate, rule};
    use stellar_agent_core::profile::caip2::MAINNET_PASSPHRASE;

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
        assert_refusal(&result, "sep24.invalid_operation");
        let json = serde_json::to_string(&result).unwrap();
        assert!(!json.contains("CREDMARKER7"));
        assert!(json.contains("operation must be 'deposit' or 'withdraw'"));
        assert_eq!(fx.usage("rate_limit").1, 0);
    }

    /// The arguments of a deposit with `anchor` as its one more argument.
    fn deposit_args(anchor: Option<(&str, &str)>) -> Sep24InteractiveUrlArgs {
        let mut args = json!({
            "chain_id": "stellar:testnet",
            "operation": "deposit",
            "asset_code": "USDC",
            "jwt": "fixture-token"
        });
        if let Some((field, value)) = anchor {
            args[field] = json!(value);
        }
        serde_json::from_value(args).unwrap()
    }

    /// With `max_calls = 1` a call that asked an anchor stays counted when the
    /// anchor declares another network, and the next call refuses before it
    /// asks the anchor.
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
        let mut fetches = 0;
        for code in [
            "sep24.chain_anchor_network_mismatch",
            "policy.deny.rate_limit_exceeded",
        ] {
            let result = fx
                .server
                .sep24_interactive_url_with(
                    deposit_args(Some(("anchor_domain", ANCHOR))),
                    async |_: &str| {
                        fetches += 1;
                        Ok(anchor_toml(Some(MAINNET_PASSPHRASE)))
                    },
                )
                .await
                .unwrap();
            assert_refusal(&result, code);
            assert_eq!(fx.usage("rate_limit").1, 1, "{code}");
            assert_eq!(fetches, 1, "{code}");
        }
    }

    /// A call that names no usable transfer server refuses with its code and
    /// costs no quota.
    #[tokio::test]
    #[serial_test::serial(keyring)]
    #[serial_test::serial]
    async fn a_refused_transfer_server_costs_no_quota() {
        let fx = Fixture::new(vec![rule(
            "stellar_sep24_interactive_url",
            vec![rate(1)],
            false,
        )])
        .await;
        let no_public_name = "fetch failed at anchor_domain: the value must be a public host \
                              name in lowercase, such as testanchor.stellar.org";
        for (anchor, code, message) in [
            (
                None,
                "anchor.invalid_domain",
                "either anchor_domain or transfer_server_sep0024 must be provided",
            ),
            (
                Some(("transfer_server_sep0024", "http://example.invalid")),
                "anchor.invalid_direct_url",
                "transfer server URL must use https://",
            ),
            (
                Some(("anchor_domain", "bad/domain")),
                "anchor.fetch_failed",
                no_public_name,
            ),
            (
                Some(("anchor_domain", "localhost")),
                "anchor.fetch_failed",
                no_public_name,
            ),
            (
                Some(("anchor_domain", "127.0.0.1")),
                "anchor.fetch_failed",
                no_public_name,
            ),
        ] {
            let result = fx
                .server
                .stellar_sep24_interactive_url(Parameters(deposit_args(anchor)))
                .await
                .unwrap();
            let (got, text, _) = assert_business_envelope(&result);
            assert_eq!((got.as_str(), text.as_str()), (code, message), "{anchor:?}");
            assert_eq!(fx.usage("rate_limit").1, 0, "{anchor:?}");
        }
    }

    /// The answer carries the session of the anchor and every warning.
    #[test]
    fn the_output_carries_the_session_and_the_warnings() {
        let result = Sep24InteractiveResult {
            interactive_url: "https://anchor.example/page".to_owned(),
            transaction_id: "82fhs729f63dh0v4".to_owned(),
            handoff_note: "note".to_owned(),
        };
        assert_eq!(
            build_sep24_output(&result, "deposit", "USDC", &["not checked".to_owned()]),
            json!({
                "interactive_url": "https://anchor.example/page",
                "transaction_id": "82fhs729f63dh0v4",
                "handoff_note": "note",
                "will_auto_open": false,
                "operation": "deposit",
                "asset_code": "USDC",
                "warnings": ["not checked"],
            })
        );
    }

    /// The policy verdict precedes the operation and the anchor: each call here
    /// also fails a later check, whose code an allowed call reports. The test
    /// above allows the direct URL.
    #[tokio::test]
    #[serial_test::serial(keyring)]
    #[serial_test::serial]
    async fn a_policy_refusal_precedes_the_anchor_checks() {
        use crate::tools::{
            common::tests::MockPolicyEngine, message_signing_tests::Fixture,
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
}
