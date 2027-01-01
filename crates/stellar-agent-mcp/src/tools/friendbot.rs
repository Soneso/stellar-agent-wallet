//! `stellar_friendbot` MCP tool: funds a testnet account via Friendbot.

use rmcp::{
    handler::server::wrapper::Parameters,
    model::{CallToolResult, ContentBlock},
    schemars, serde, tool, tool_router,
};
use serde_json::json;
use stellar_agent_mcp_macros::mcp_tool_router;

use super::help;
use crate::server::WalletServer;
use stellar_agent_network::friendbot::{default_friendbot_url, validate_friendbot_url};

/// Arguments for the `stellar_friendbot` MCP tool.
#[derive(Debug, serde::Deserialize, schemars::JsonSchema)]
#[serde(crate = "rmcp::serde")]
pub struct StellarFriendbotArgs {
    #[doc = help::testnet_chain_id!()]
    pub chain_id: String,

    /// G address of the account to fund; an M address is refused.
    pub account_id: String,

    #[doc = "Another Friendbot of the Stellar Development Foundation; other hosts are refused. \
        Leave out for `https://friendbot.stellar.org`."]
    pub friendbot_url: Option<String>,
}

#[mcp_tool_router]
#[tool_router(router = friendbot_tool_router, vis = "pub(crate)")]
impl WalletServer {
    /// Funds a testnet account via the Stellar Friendbot HTTP endpoint.
    ///
    /// Every supplied `friendbot_url` passes [`validate_friendbot_url`]. The
    /// CLI's opt-out of that allow-list is not offered here, because an agent
    /// could then make the wallet send a request to any host.
    ///
    /// # Errors
    ///
    /// `invalid_params` for a chain other than the profile's, an `account_id`
    /// that is not a G-strkey or a URL outside the allow-list. A refusal of the
    /// profile or policy and a failed Friendbot call are tool errors.
    #[mcp_tool_item(
        name = "stellar_friendbot",
        destructive_hint = true,
        read_only_hint = false,
        chain_id_required = true
    )]
    #[tool(
        name = "stellar_friendbot",
        description = "Create a test account and give it test XLM, which has no value. Works \
            only on a testnet profile without protections. It acts at once, also where a rule asks \
            for an approval. To create an account with money of the wallet, use \
            stellar_create_account. The answer holds tx_hash. After an error read stellar_balances \
            before you try again: the account may already have its money.",
        annotations(read_only_hint = false, destructive_hint = true)
    )]
    async fn stellar_friendbot(
        &self,
        Parameters(args): Parameters<StellarFriendbotArgs>,
    ) -> Result<CallToolResult, rmcp::ErrorData> {
        self.friendbot_with(args, stellar_agent_network::fund_with_friendbot)
            .await
    }
}

impl WalletServer {
    async fn friendbot_with<F>(
        &self,
        args: StellarFriendbotArgs,
        fund: F,
    ) -> Result<CallToolResult, rmcp::ErrorData>
    where
        F: AsyncFnOnce(
            &str,
            &str,
            &str,
            &str,
        ) -> Result<
            stellar_agent_network::FriendbotResult,
            stellar_agent_network::FriendbotError,
        >,
    {
        // A mainnet profile gets its own refusals below: the policy, the URL,
        // then `network.friendbot_mainnet_forbidden`.
        if !self.security_profile().chain_id.is_mainnet()
            && let Some(refusal) =
                self.unsupported_write_refusal(crate::tools::common::mainnet_write_forbidden_result)
        {
            return Ok(refusal);
        }
        let args_value = json!({
            "chain_id": &args.chain_id,
            "account_id": &args.account_id,
        });
        // The tool signs nothing, so an approval requirement proceeds.
        if let Err(e) = self
            .dispatch_gate("stellar_friendbot", &args_value, &args.chain_id)
            .await
        {
            return e.into_result();
        }

        // Friendbot creates an `AccountId`, so an M-strkey refuses with its own
        // reason.
        crate::tools::common::validate_plain_account(&args.account_id, "account_id")?;

        let friendbot_url: String = args
            .friendbot_url
            .clone()
            .or_else(|| default_friendbot_url(self.context.chain_id).map(str::to_owned))
            .ok_or_else(|| {
                rmcp::ErrorData::invalid_params("no default friendbot URL for this chain", None)
            })?;
        if let Err(err) = validate_friendbot_url(&friendbot_url) {
            return Err(rmcp::ErrorData::invalid_params(
                format!("friendbot_url not allowed: {err}"),
                None,
            ));
        }

        // The passphrase, not `chain_id`, reaches the mainnet check of the
        // funding operation, so it holds even if the policy gate is bypassed.
        let network_passphrase = self.context.network_passphrase();

        if let Err(error) = self.admit_own_rule("stellar_friendbot") {
            return error.into_result();
        }
        match fund(
            &friendbot_url,
            &args.account_id,
            network_passphrase,
            &self.context.rpc_url,
        )
        .await
        {
            Ok(result) => {
                let envelope = stellar_agent_core::envelope::Envelope::ok(result);
                let json = envelope
                    .to_json_pretty()
                    .unwrap_or_else(|_| String::from("{}"));
                Ok(CallToolResult::success(vec![ContentBlock::text(json)]))
            }
            Err(err) => Ok(crate::tools::common::wallet_error_result(&err.error)),
        }
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// Test helpers
// ─────────────────────────────────────────────────────────────────────────────

#[cfg(any(test, feature = "test-helpers"))]
impl WalletServer {
    /// Calls `stellar_friendbot` with the given args, bypassing the rmcp transport.
    ///
    /// This mirrors `call_stellar_balances` and exists only for integration
    /// tests that need to exercise handler-level validation without stdio
    /// framing.
    #[doc(hidden)]
    pub async fn call_stellar_friendbot(
        &self,
        args: StellarFriendbotArgs,
    ) -> Result<CallToolResult, rmcp::ErrorData> {
        self.stellar_friendbot(Parameters(args)).await
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used, reason = "test fixtures and assertions")]

    use super::*;
    use std::sync::Mutex;
    use stellar_agent_core::policy::{ApprovalRequest, Decision};
    use stellar_agent_core::profile::schema::Profile;
    use stellar_agent_network::FriendbotResult;
    use stellar_agent_network::friendbot::fund_with_friendbot_allowing_loopback;
    use wiremock::matchers::{method, query_param};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    use crate::tools::message_signing_tests::assert_refusal;
    use crate::tools::sep43_effects::tests::{Fixture, UnrecordableEngine, per_day, rate, rule};

    const ACCOUNT: &str = "GBZXN7PIRZGNMHGA7MUUUF4GWPY5AYPV6LY4UV2GL6VJGIQRXFDNMADI";
    const TX_HASH: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

    fn friendbot_result(account: &str) -> FriendbotResult {
        serde_json::from_value(json!({
            "tx_hash": TX_HASH,
            "account_id": account,
            "friendbot_url_used": "https://friendbot.stellar.org",
            "funding_confirmed_after_ms": 17,
        }))
        .expect("FriendbotResult fixture")
    }

    #[tokio::test]
    #[serial_test::serial(keyring)]
    #[serial_test::serial]
    async fn stellar_friendbot_forwards_arguments_and_renders_success_envelope() {
        let sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().expect("sandbox");
        let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(sandbox.path());
        let account = ACCOUNT;
        let profile = Profile::builder_testnet("svc", "acct", "n-svc", "n-acct")
            .with_noop_engine()
            .build();
        let expected_rpc = profile.rpc_url.clone();
        let server = WalletServer::new(profile).expect("server");
        let recorded: Mutex<Vec<(String, String, String, String)>> = Mutex::new(Vec::new());
        let fixture = friendbot_result(account);

        let result = server
            .friendbot_with(
                StellarFriendbotArgs {
                    chain_id: "stellar:testnet".to_owned(),
                    account_id: account.to_owned(),
                    friendbot_url: None,
                },
                async |url, account_id, passphrase, rpc_url| {
                    recorded.lock().expect("lock").push((
                        url.to_owned(),
                        account_id.to_owned(),
                        passphrase.to_owned(),
                        rpc_url.to_owned(),
                    ));
                    Ok(fixture)
                },
            )
            .await
            .expect("tool result");

        assert_ne!(result.is_error, Some(true));
        let text = &result.content[0].as_text().expect("text envelope").text;
        let envelope: serde_json::Value = serde_json::from_str(text).expect("JSON envelope");
        assert_eq!(envelope["ok"], true);
        assert_eq!(envelope["data"]["tx_hash"], TX_HASH);
        assert_eq!(envelope["data"]["account_id"], account);
        assert_eq!(
            envelope["data"]["friendbot_url_used"],
            "https://friendbot.stellar.org"
        );
        let calls = recorded.into_inner().expect("lock");
        assert_eq!(calls.len(), 1);
        assert_eq!(
            calls[0],
            (
                "https://friendbot.stellar.org".to_owned(),
                account.to_owned(),
                "Test SDF Network ; September 2015".to_owned(),
                expected_rpc,
            )
        );
    }

    #[tokio::test]
    #[serial_test::serial(keyring)]
    #[serial_test::serial]
    async fn stellar_friendbot_reports_an_account_created_by_an_earlier_attempt() {
        let sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().expect("sandbox");
        let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(sandbox.path());
        let account = ACCOUNT;
        let mock = MockServer::start().await;
        Mock::given(method("GET"))
            .and(query_param("addr", account))
            .respond_with(ResponseTemplate::new(400).set_body_json(json!({
                "type": "https://stellar.org/horizon-errors/bad_request",
                "title": "Bad Request",
                "status": 400,
                "detail": "createAccountAlreadyExist (AAAAAAAAAGT/////AAAAAQAAAAAAAAAA/////AAAAAA=)",
            })))
            .expect(1)
            .mount(&mock)
            .await;
        let profile = Profile::builder_testnet("svc", "acct", "n-svc", "n-acct")
            .with_noop_engine()
            .build();
        let server = WalletServer::new(profile).expect("server");
        let mock_uri = mock.uri();
        let result = server
            .friendbot_with(
                StellarFriendbotArgs {
                    chain_id: "stellar:testnet".to_owned(),
                    account_id: account.to_owned(),
                    friendbot_url: None,
                },
                async |_url, account_id, passphrase, rpc_url| {
                    fund_with_friendbot_allowing_loopback(
                        &mock_uri, account_id, passphrase, rpc_url,
                    )
                    .await
                },
            )
            .await
            .expect("tool result");
        assert_eq!(result.is_error, Some(true));
        let text = &result.content[0].as_text().expect("text envelope").text;
        let envelope: serde_json::Value = serde_json::from_str(text).expect("JSON envelope");
        assert_eq!(envelope["ok"], false);
        assert_eq!(
            envelope["error"]["code"],
            "network.friendbot_account_already_funded"
        );
        assert!(
            envelope["error"]["message"]
                .as_str()
                .expect("message")
                .contains(account)
        );
        mock.verify().await;
    }

    /// The funding request keeps the endpoint's path and other query pairs,
    /// drops its fragment, and carries exactly one `addr` holding the account.
    #[tokio::test]
    #[serial_test::serial(keyring)]
    #[serial_test::serial]
    async fn friendbot_preserves_query_and_fragment() {
        let sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().expect("sandbox");
        let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(sandbox.path());
        let account = ACCOUNT;
        let profile = Profile::builder_testnet("svc", "acct", "n-svc", "n-acct")
            .with_noop_engine()
            .build();
        let server = WalletServer::new(profile).expect("server");
        let cases: [(&str, &[(&str, &str)]); 5] = [
            ("https://friendbot.stellar.org/friendbot", &[]),
            (
                "https://friendbot.stellar.org/friendbot?lang=en",
                &[("lang", "en")],
            ),
            ("https://friendbot.stellar.org/friendbot#details", &[]),
            (
                "https://friendbot.stellar.org/friendbot?lang=en#details",
                &[("lang", "en")],
            ),
            (
                "https://friendbot.stellar.org/friendbot?addr=GOTHER&lang=en",
                &[("lang", "en")],
            ),
        ];
        for (endpoint, kept) in cases {
            let mock = MockServer::start().await;
            Mock::given(method("GET"))
                .respond_with(ResponseTemplate::new(400).set_body_json(json!({
                    "type": "https://stellar.org/horizon-errors/bad_request",
                    "title": "Bad Request",
                    "status": 400,
                    "detail": "createAccountAlreadyExist (AAAAAAAAAGT/////AAAAAQAAAAAAAAAA/////AAAAAA=)",
                })))
                .mount(&mock)
                .await;
            let port = mock.address().port();
            let result = server
                .friendbot_with(
                    StellarFriendbotArgs {
                        chain_id: "stellar:testnet".to_owned(),
                        account_id: account.to_owned(),
                        friendbot_url: Some(endpoint.to_owned()),
                    },
                    async |url, account_id, passphrase, rpc_url| {
                        let mut local = url::Url::parse(url).expect("endpoint URL");
                        local.set_scheme("http").expect("scheme");
                        local.set_host(Some("127.0.0.1")).expect("host");
                        local.set_port(Some(port)).expect("port");
                        fund_with_friendbot_allowing_loopback(
                            local.as_str(),
                            account_id,
                            passphrase,
                            rpc_url,
                        )
                        .await
                    },
                )
                .await
                .expect("tool result");
            assert_eq!(result.is_error, Some(true), "{endpoint}");
            let text = &result.content[0].as_text().expect("text envelope").text;
            let envelope: serde_json::Value = serde_json::from_str(text).expect("JSON envelope");
            assert_eq!(
                envelope["error"]["code"], "network.friendbot_account_already_funded",
                "{endpoint}"
            );

            let requests = mock.received_requests().await.expect("received requests");
            assert_eq!(requests.len(), 1, "{endpoint}");
            let url = &requests[0].url;
            assert_eq!(url.path(), "/friendbot", "{endpoint}");
            let (addrs, others): (Vec<_>, Vec<_>) = url
                .query_pairs()
                .into_owned()
                .partition(|(key, _)| key == "addr");
            assert_eq!(
                addrs,
                [("addr".to_owned(), account.to_owned())],
                "{endpoint}"
            );
            let expected: Vec<(String, String)> = kept
                .iter()
                .map(|(key, value)| ((*key).to_owned(), (*value).to_owned()))
                .collect();
            assert_eq!(others, expected, "{endpoint}");
        }
    }

    #[tokio::test]
    #[serial_test::serial(keyring)]
    #[serial_test::serial]
    async fn stellar_friendbot_refuses_loopback_url_before_funding_operation() {
        let sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().expect("sandbox");
        let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(sandbox.path());
        let account = ACCOUNT;
        let mock = MockServer::start().await;
        Mock::given(method("GET"))
            .respond_with(ResponseTemplate::new(200))
            .expect(0)
            .mount(&mock)
            .await;
        let profile = Profile::builder_testnet("svc", "acct", "n-svc", "n-acct")
            .with_noop_engine()
            .build();
        let server = WalletServer::new(profile).expect("server");
        let calls: Mutex<usize> = Mutex::new(0);

        let err = server
            .friendbot_with(
                StellarFriendbotArgs {
                    chain_id: "stellar:testnet".to_owned(),
                    account_id: account.to_owned(),
                    friendbot_url: Some(mock.uri()),
                },
                async |_, _, _, _| {
                    *calls.lock().expect("lock") += 1;
                    Err(stellar_agent_network::FriendbotError {
                        error: stellar_agent_core::error::WalletError::Network(
                            stellar_agent_core::error::NetworkError::FriendbotMainnetForbidden,
                        ),
                        request_sent: false,
                    })
                },
            )
            .await
            .expect_err("loopback URL must be rejected before calling the funding operation");

        assert_eq!(err.code, rmcp::model::ErrorCode::INVALID_PARAMS);
        assert_eq!(
            err.message.as_ref(),
            "friendbot_url not allowed: the friendbot URL must use HTTPS"
        );
        assert_eq!(*calls.lock().expect("lock"), 0);
        mock.verify().await;
    }

    /// Calls the tool of `fx` with a funding operation that adds to `funded`.
    async fn fund_once(fx: &Fixture, funded: &Mutex<usize>) -> CallToolResult {
        fx.server
            .friendbot_with(
                StellarFriendbotArgs {
                    chain_id: "stellar:testnet".to_owned(),
                    account_id: ACCOUNT.to_owned(),
                    friendbot_url: None,
                },
                async |_, account_id, _, _| {
                    *funded.lock().expect("lock") += 1;
                    Ok(friendbot_result(account_id))
                },
            )
            .await
            .expect("tool result")
    }

    /// With `max_calls = 1` one request is sent and counted, also under a rule
    /// that requires approval; the next call refuses without a request.
    #[tokio::test]
    #[serial_test::serial(keyring)]
    #[serial_test::serial]
    async fn the_rate_limit_admits_one_funding_request() {
        let approval = Decision::RequireApproval(ApprovalRequest::new("nonce".into(), 120));
        for decision in [Decision::Allow, approval] {
            let mut limited = rule("stellar_friendbot", vec![rate(1)], false);
            limited.decision = decision;
            let fx = Fixture::new(vec![limited]).await;
            let funded = Mutex::new(0);
            assert_ne!(fund_once(&fx, &funded).await.is_error, Some(true));
            assert_eq!(fx.usage("rate_limit").1, 1);
            let second = fund_once(&fx, &funded).await;
            assert_refusal(&second, "policy.deny.rate_limit_exceeded");
            assert_eq!(*funded.lock().expect("lock"), 1);
            assert_eq!(fx.usage("rate_limit").1, 1);
        }
    }

    /// Accounting that fails after the gate allowed the call withholds the
    /// request.
    #[tokio::test]
    #[serial_test::serial(keyring)]
    #[serial_test::serial]
    async fn unavailable_accounting_withholds_the_funding_request() {
        let mut fx = Fixture::new(Vec::new()).await;
        fx.server
            .set_policy_engine_for_test(std::sync::Arc::new(UnrecordableEngine));
        let funded = Mutex::new(0);
        assert_refusal(&fund_once(&fx, &funded).await, "policy.engine_required");
        assert_eq!(*funded.lock().expect("lock"), 0);
    }

    /// The signatures, the session and the request take no charge under a rule
    /// without a `rate_limit`, so no window file exists after them.
    #[tokio::test]
    #[serial_test::serial(keyring)]
    #[serial_test::serial]
    async fn a_rule_without_a_rate_limit_writes_no_window_file() {
        for tool in [
            "stellar_sep53_sign_message",
            "stellar_sep43_sign_message",
            "stellar_sep24_interactive_url",
            "stellar_friendbot",
        ] {
            let fx = Fixture::new(vec![rule(tool, vec![per_day(1)], false)]).await;
            let message = json!({"chain_id": "stellar:testnet", "message": "text"});
            let (result, refusal) = match tool {
                "stellar_sep53_sign_message" => {
                    let args = serde_json::from_value(message).expect("arguments");
                    (fx.server.call_stellar_sep53_sign_message(args).await, None)
                }
                "stellar_sep43_sign_message" => {
                    let args = serde_json::from_value(message).expect("arguments");
                    (fx.server.call_stellar_sep43_sign_message(args).await, None)
                }
                "stellar_sep24_interactive_url" => {
                    let args = serde_json::from_value(json!({
                        "chain_id": "stellar:testnet",
                        "operation": "deposit",
                        "asset_code": "USDC",
                        "jwt": "fixture-token",
                    }))
                    .expect("arguments");
                    (
                        fx.server
                            .stellar_sep24_interactive_url(Parameters(args))
                            .await,
                        Some("anchor.invalid_domain"),
                    )
                }
                _ => (Ok(fund_once(&fx, &Mutex::new(0)).await), None),
            };
            let result = result.expect("tool result");
            match refusal {
                Some(code) => assert_refusal(&result, code),
                None => assert_ne!(result.is_error, Some(true), "{tool}"),
            }
            let window = stellar_agent_core::profile::schema::default_policy_window_state_path_for(
                &fx.server.profile_name_for_approval(),
            );
            assert!(!window.exists(), "{tool}");
        }
    }
}
