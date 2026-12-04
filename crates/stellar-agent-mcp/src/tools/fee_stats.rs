//! `stellar_fee_stats` MCP tool: fetches Stellar RPC fee statistics.

use rmcp::{
    handler::server::wrapper::Parameters,
    model::{CallToolResult, Content},
    schemars, serde, tool, tool_router,
};
use serde_json::json;
use stellar_agent_mcp_macros::mcp_tool_router;

use crate::server::WalletServer;
use stellar_agent_network::{
    FeeReadCompositionError, ReadClientError, ReadEndpoint, read_fee_statistics,
};

/// Arguments for the `stellar_fee_stats` MCP tool.
#[derive(Debug, serde::Deserialize, schemars::JsonSchema)]
#[serde(crate = "rmcp::serde")]
pub struct StellarFeeStatsArgs {
    /// CAIP-2 chain identifier: `stellar:testnet` or `stellar:mainnet`.
    pub chain_id: String,

    /// Optional Stellar RPC URL override matching an endpoint configured on the
    /// active security profile.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rpc_url: Option<String>,
}

#[mcp_tool_router]
#[tool_router(router = fee_stats_tool_router, vis = "pub(crate)")]
impl WalletServer {
    /// Fetches Stellar RPC `getFeeStats`.
    #[mcp_tool_item(
        name = "stellar_fee_stats",
        destructive_hint = false,
        read_only_hint = true,
        chain_id_required = true
    )]
    #[tool(
        name = "stellar_fee_stats",
        description = "Fetch Stellar RPC getFeeStats. Returns classic inclusion_fee and \
                       soroban_inclusion_fee percentile distributions. read_only_hint=true; \
                       destructive_hint=false.",
        annotations(read_only_hint = true, destructive_hint = false)
    )]
    async fn stellar_fee_stats(
        &self,
        Parameters(args): Parameters<StellarFeeStatsArgs>,
    ) -> Result<CallToolResult, rmcp::ErrorData> {
        let args_value = json!({
            "chain_id": &args.chain_id,
            "rpc_url_override": args.rpc_url.is_some(),
        });
        // Read-only tool: RequireApproval produces no signing material; proceed.
        if let Err(e) = self
            .dispatch_gate("stellar_fee_stats", &args_value, &args.chain_id)
            .await
        {
            return e.into_result();
        }

        let endpoint = ReadEndpoint::ProfileFee {
            context: &self.context,
            profile: self.security_profile(),
            rpc_url: args.rpc_url.as_deref(),
        };

        match read_fee_statistics(endpoint).await {
            Ok(view) => {
                let envelope = stellar_agent_core::envelope::Envelope::ok(view);
                let json = envelope
                    .to_json_pretty()
                    .unwrap_or_else(|_| String::from("{}"));
                Ok(CallToolResult::success(vec![Content::text(json)]))
            }
            Err(FeeReadCompositionError::Client(ReadClientError::InvalidInput(error))) => Err(
                rmcp::ErrorData::invalid_params(format!("invalid rpc_url: {error}"), None),
            ),
            Err(FeeReadCompositionError::Client(ReadClientError::Construction(error))) => {
                crate::tools::common::rpc_client_failure(&error)
            }
            Err(FeeReadCompositionError::Fetch(err)) => {
                let wallet_err = stellar_agent_core::WalletError::Network(err);
                let envelope = crate::tools::common::redacted_wallet_error_envelope(&wallet_err);
                let json = envelope
                    .to_json_pretty()
                    .unwrap_or_else(|_| String::from("{}"));
                let mut result = CallToolResult::success(vec![Content::text(json)]);
                result.is_error = Some(true);
                Ok(result)
            }
        }
    }
}

#[cfg(any(test, feature = "test-helpers"))]
impl WalletServer {
    /// Calls `stellar_fee_stats` directly for integration tests.
    #[doc(hidden)]
    pub async fn call_stellar_fee_stats(
        &self,
        args: StellarFeeStatsArgs,
    ) -> Result<CallToolResult, rmcp::ErrorData> {
        self.stellar_fee_stats(Parameters(args)).await
    }
}

#[cfg(test)]
mod tests {
    #![allow(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        reason = "test-only assertions"
    )]

    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use stellar_agent_core::profile::schema::{
        KeyringEntryRef, PrimaryProviderRecord, Profile, Providers, RpcCredentialPlacement,
    };
    use stellar_agent_test_support::keyring_mock;
    use stellar_agent_test_support::xdr_fixtures::EchoIdResponder;
    use wiremock::matchers::method;
    use wiremock::{Mock, MockServer};

    use super::StellarFeeStatsArgs;
    use crate::server::WalletServer;

    const PROFILE_RPC: &str = "https://rpc.profile.example/v1";

    fn fee_stats_payload(latest_ledger: u64) -> serde_json::Value {
        let fees = serde_json::json!({
            "max": "1000", "min": "100", "mode": "100",
            "p10": "100", "p20": "110", "p30": "120", "p40": "130",
            "p50": "140", "p60": "150", "p70": "160", "p80": "170",
            "p90": "180", "p95": "200", "p99": "250",
            "transactionCount": "12", "ledgerCount": "5"
        });
        serde_json::json!({
            "sorobanInclusionFee": fees,
            "inclusionFee": fees,
            "latestLedger": latest_ledger
        })
    }

    async fn mock_fee_server(latest_ledger: u64) -> MockServer {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .respond_with(EchoIdResponder::new(fee_stats_payload(latest_ledger)))
            .mount(&server)
            .await;
        server
    }

    fn result_json(result: &rmcp::model::CallToolResult) -> serde_json::Value {
        let text = &result.content[0].as_text().unwrap().text;
        serde_json::from_str(text).unwrap()
    }

    #[tokio::test]
    #[serial_test::serial(keyring)]
    #[serial_test::serial]
    async fn fee_stats_client_refusals_keep_error_channels() {
        let home = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(home.path());
        let rpc = mock_fee_server(12345).await;
        let primary_url = rpc.uri();
        let entry = KeyringEntryRef::new("read-refusals", "primary");
        let profile = Profile::builder_testnet("svc", "acct", "n-svc", "n-acct")
            .rpc_url(&primary_url)
            .primary_provider(
                PrimaryProviderRecord::new("Primary", "127.0.0.1").with_credential(
                    entry.clone(),
                    RpcCredentialPlacement::Header {
                        name: "X-API-Key".into(),
                    },
                ),
            )
            .with_noop_engine()
            .build();
        let mut server = WalletServer::new(profile).unwrap();
        for (value, code) in [
            (None, "auth.keyring_not_found"),
            (Some(""), "network.rpc_credential_refused"),
        ] {
            let reads = Arc::new(AtomicUsize::new(0));
            let counter = reads.clone();
            keyring_mock::install_with_read_hooks(vec![keyring_mock::ReadHook::new(
                &entry.service,
                &entry.account,
                Arc::new(move || {
                    counter.fetch_add(1, Ordering::SeqCst);
                }),
            )])
            .unwrap();
            if let Some(value) = value {
                keyring_core::Entry::new(&entry.service, &entry.account)
                    .unwrap()
                    .set_password(value)
                    .unwrap();
            }
            let error = server
                .call_stellar_fee_stats(StellarFeeStatsArgs {
                    chain_id: "stellar:testnet".into(),
                    rpc_url: Some("DO-NOT-ECHO %%".into()),
                })
                .await
                .unwrap_err();
            assert_eq!(error.code, rmcp::model::ErrorCode::INVALID_PARAMS);
            assert!(!error.message.contains("DO-NOT-ECHO"));
            assert_eq!(reads.load(Ordering::SeqCst), 0);
            assert!(rpc.received_requests().await.unwrap().is_empty());

            let result = server
                .call_stellar_fee_stats(StellarFeeStatsArgs {
                    chain_id: "stellar:testnet".into(),
                    rpc_url: None,
                })
                .await
                .unwrap();
            assert_eq!(result.is_error, Some(true));
            assert_eq!(result_json(&result)["error"]["code"], code);
            assert_eq!(reads.load(Ordering::SeqCst), 1);
            assert!(rpc.received_requests().await.unwrap().is_empty());

            server.context.rpc_url = "ftp://transport.invalid/DO-NOT-ECHO".into();
            let error = server
                .call_stellar_fee_stats(StellarFeeStatsArgs {
                    chain_id: "stellar:testnet".into(),
                    rpc_url: None,
                })
                .await
                .unwrap_err();
            assert_eq!(error.code, rmcp::model::ErrorCode::INTERNAL_ERROR);
            assert!(error.message.contains("rpc_client_error"));
            assert!(!error.message.contains("DO-NOT-ECHO"));
            assert_eq!(reads.load(Ordering::SeqCst), 1);
            assert!(rpc.received_requests().await.unwrap().is_empty());
            server.context.rpc_url = primary_url.clone();
        }
    }

    #[tokio::test]
    #[serial_test::serial]
    async fn fee_stats_override_uses_active_security_profile() {
        let home = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(home.path());
        let primary_rpc = mock_fee_server(222).await;
        let selected_rpc = mock_fee_server(111).await;
        let stale_rpc = mock_fee_server(333).await;
        let profile =
            Profile::builder_mainnet_named("read", PROFILE_RPC, "svc", "acct", "n-svc", "n-acct")
                .with_noop_engine()
                .build();
        let mut server = WalletServer::new(profile.clone()).unwrap();
        let selected = "https://selected.profile.example/v1";
        server.context = server.context.clone().with_test_transport_routes(&[
            ("rpc.profile.example", &primary_rpc.uri()),
            ("selected.profile.example", &selected_rpc.uri()),
            ("stale.example", &stale_rpc.uri()),
        ]);
        server.context.rpc_url = selected.into();

        let default_res = server
            .call_stellar_fee_stats(StellarFeeStatsArgs {
                chain_id: "stellar:mainnet".into(),
                rpc_url: None,
            })
            .await
            .unwrap();
        assert_ne!(default_res.is_error, Some(true));
        assert_eq!(result_json(&default_res)["data"]["latest_ledger"], 111);

        let override_res = server
            .call_stellar_fee_stats(StellarFeeStatsArgs {
                chain_id: "stellar:mainnet".into(),
                rpc_url: Some(PROFILE_RPC.into()),
            })
            .await
            .unwrap();
        assert_ne!(override_res.is_error, Some(true));
        assert_eq!(result_json(&override_res)["data"]["latest_ledger"], 222);

        let directory = home.path().join("profiles");
        stellar_agent_core::profile::loader::save_to_dir("read", &profile, &directory).unwrap();
        let context = stellar_agent_network::NetworkContext::mainnet_write(
            &profile,
            &stellar_agent_core::profile::ResolvedProfileName::from_flag("read"),
            &directory,
            stellar_agent_network::MainnetEndpointFlags::default(),
        );
        if stellar_agent_core::build_info::MAINNET_WRITE {
            let context = context.unwrap();
            server.mainnet_context = Some(Arc::new(context));
            // A stale public view cannot replace the checked profile's admission endpoints.
            Arc::make_mut(&mut server.profile).rpc_url = "https://stale.example/rpc".into();
            let active_res = server
                .call_stellar_fee_stats(StellarFeeStatsArgs {
                    chain_id: "stellar:mainnet".into(),
                    rpc_url: Some(PROFILE_RPC.into()),
                })
                .await
                .unwrap();
            assert_ne!(active_res.is_error, Some(true));
            assert_eq!(result_json(&active_res)["data"]["latest_ledger"], 222);

            let stale_err = server
                .call_stellar_fee_stats(StellarFeeStatsArgs {
                    chain_id: "stellar:mainnet".into(),
                    rpc_url: Some("https://stale.example/rpc".into()),
                })
                .await
                .unwrap_err();
            assert_eq!(stale_err.code, rmcp::model::ErrorCode::INVALID_PARAMS);
            assert!(stale_err.message.contains("configured endpoint"));
            assert!(stale_rpc.received_requests().await.unwrap().is_empty());

            let default_res = server
                .call_stellar_fee_stats(StellarFeeStatsArgs {
                    chain_id: "stellar:mainnet".into(),
                    rpc_url: None,
                })
                .await
                .unwrap();
            assert_ne!(default_res.is_error, Some(true));
            assert_eq!(result_json(&default_res)["data"]["latest_ledger"], 111);
            assert_eq!(selected_rpc.received_requests().await.unwrap().len(), 2);
            assert_eq!(primary_rpc.received_requests().await.unwrap().len(), 2);
        } else {
            assert_eq!(
                context.err().unwrap().code(),
                "network.mainnet_write_forbidden"
            );
            assert_eq!(selected_rpc.received_requests().await.unwrap().len(), 1);
            assert_eq!(primary_rpc.received_requests().await.unwrap().len(), 1);
        }
    }

    /// Configured profile endpoints whose URL differs from `profile.rpc_url`
    /// send requests without the primary credential and read no keyring entry;
    /// an exact match to `profile.rpc_url` (or `None`) reads the credential
    /// once and sends it in the configured placement. Unconfigured, malformed,
    /// or credentialed inputs refuse with `INVALID_PARAMS` before any keyring
    /// read or HTTP request, naming the failed rule and never the URL.
    #[tokio::test]
    #[serial_test::serial(keyring)]
    #[serial_test::serial]
    async fn fee_stats_input_url_gets_no_credential() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        const CREDENTIAL: &str = "fee-stats-credential";

        for placement in [
            RpcCredentialPlacement::Header {
                name: "X-API-Key".to_owned(),
            },
            RpcCredentialPlacement::Query {
                name: "apikey".to_owned(),
            },
            RpcCredentialPlacement::Path {},
        ] {
            let primary_rpc = mock_fee_server(111).await;
            let secondary_rpc = mock_fee_server(222).await;
            let oracle_rpc = mock_fee_server(333).await;
            let primary_url = format!("{}/v1", primary_rpc.uri());
            let secondary_url = format!("{}/v2", secondary_rpc.uri());
            let oracle_url = format!("{}/v3", oracle_rpc.uri());

            let entry = KeyringEntryRef::new("stellar-agent-rpc-fee-stats", "primary");
            let reads = Arc::new(AtomicUsize::new(0));
            let counter = Arc::clone(&reads);
            keyring_mock::install_with_read_hooks(vec![keyring_mock::ReadHook::new(
                &entry.service,
                &entry.account,
                Arc::new(move || {
                    counter.fetch_add(1, Ordering::SeqCst);
                }),
            )])
            .unwrap();
            keyring_core::Entry::new(&entry.service, &entry.account)
                .unwrap()
                .set_password(CREDENTIAL)
                .unwrap();

            let mut profile = Profile::builder_testnet("svc", "acct", "n-svc", "n-acct")
                .rpc_url(&primary_url)
                .oracle_provider_url(url::Url::parse(&oracle_url).unwrap())
                .with_noop_engine()
                .build();
            profile.secondary_rpc_url = Some(secondary_url.clone());
            let mut providers = Providers::default();
            providers.primary = Some(
                PrimaryProviderRecord::new("Primary", "127.0.0.1")
                    .with_credential(entry.clone(), placement.clone()),
            );
            profile.providers = Some(providers);
            let server = WalletServer::new(profile).unwrap();

            let assert_destination =
                |request: &wiremock::Request, expected_url: &str, credentialed: bool| {
                    let mut expected = url::Url::parse(expected_url).unwrap();
                    match (&placement, credentialed) {
                        (RpcCredentialPlacement::Header { name }, true) => {
                            assert_eq!(
                                request.url.path(),
                                expected.path(),
                                "path for {expected_url}"
                            );
                            assert_eq!(
                                request.url.query(),
                                expected.query(),
                                "query for {expected_url}"
                            );
                            assert!(
                                request
                                    .headers
                                    .get(name.as_str())
                                    .is_some_and(|v| v == CREDENTIAL),
                                "credentialed request must carry header {name}"
                            );
                        }
                        (RpcCredentialPlacement::Header { name }, false) => {
                            assert_eq!(
                                request.url.path(),
                                expected.path(),
                                "path for {expected_url}"
                            );
                            assert_eq!(
                                request.url.query(),
                                expected.query(),
                                "query for {expected_url}"
                            );
                            assert!(
                                request.headers.get(name.as_str()).is_none(),
                                "non-exact override must not carry header {name}"
                            );
                        }
                        (RpcCredentialPlacement::Query { name }, true) => {
                            expected.query_pairs_mut().append_pair(name, CREDENTIAL);
                            assert_eq!(
                                request.url.path(),
                                expected.path(),
                                "path for {expected_url}"
                            );
                            assert_eq!(
                                request.url.query(),
                                expected.query(),
                                "query for {expected_url}"
                            );
                        }
                        (RpcCredentialPlacement::Path {}, true) => {
                            let trailing_slash = expected.path().ends_with('/');
                            {
                                let mut segments = expected.path_segments_mut().unwrap();
                                segments.pop_if_empty().push(CREDENTIAL);
                                if trailing_slash {
                                    segments.push("");
                                }
                            }
                            assert_eq!(
                                request.url.path(),
                                expected.path(),
                                "path for {expected_url}"
                            );
                            assert_eq!(
                                request.url.query(),
                                expected.query(),
                                "query for {expected_url}"
                            );
                        }
                        (
                            RpcCredentialPlacement::Query { .. } | RpcCredentialPlacement::Path {},
                            false,
                        ) => {
                            assert_eq!(
                                request.url.path(),
                                expected.path(),
                                "path for {expected_url}"
                            );
                            assert_eq!(
                                request.url.query(),
                                expected.query(),
                                "query for {expected_url}"
                            );
                        }
                        _ => panic!("unsupported test placement"),
                    }
                };

            for (input, ledger, target) in [
                (primary_rpc.uri(), 111_u64, &primary_rpc),
                (format!("{primary_url}?extra=1"), 111_u64, &primary_rpc),
                (secondary_rpc.uri(), 222_u64, &secondary_rpc),
                (oracle_rpc.uri(), 333_u64, &oracle_rpc),
            ] {
                let before = target.received_requests().await.unwrap().len();
                let res = server
                    .call_stellar_fee_stats(StellarFeeStatsArgs {
                        chain_id: "stellar:testnet".into(),
                        rpc_url: Some(input.clone()),
                    })
                    .await
                    .unwrap();
                assert_ne!(res.is_error, Some(true));
                assert_eq!(result_json(&res)["data"]["latest_ledger"], ledger);
                let requests = target.received_requests().await.unwrap();
                assert_eq!(requests.len(), before + 1);
                let last = requests.last().unwrap();
                assert_destination(last, &input, false);
            }
            assert_eq!(
                reads.load(Ordering::SeqCst),
                0,
                "no keyring read for configured endpoints that differ from profile.rpc_url"
            );

            for (expected_reads, input) in [(1, None), (2, Some(primary_url.clone()))] {
                let before = primary_rpc.received_requests().await.unwrap().len();
                let res = server
                    .call_stellar_fee_stats(StellarFeeStatsArgs {
                        chain_id: "stellar:testnet".into(),
                        rpc_url: input,
                    })
                    .await
                    .unwrap();
                assert_ne!(res.is_error, Some(true));
                assert_eq!(result_json(&res)["data"]["latest_ledger"], 111);
                assert_eq!(reads.load(Ordering::SeqCst), expected_reads);
                let requests = primary_rpc.received_requests().await.unwrap();
                assert_eq!(requests.len(), before + 1);
                let last = requests.last().unwrap();
                assert_destination(last, &primary_url, true);
            }

            let primary_count_before = primary_rpc.received_requests().await.unwrap().len();
            let secondary_count_before = secondary_rpc.received_requests().await.unwrap().len();
            let oracle_count_before = oracle_rpc.received_requests().await.unwrap().len();
            for (rejected, expected_rule) in [
                (
                    "https://untrusted.example.com".to_owned(),
                    "configured endpoint",
                ),
                (
                    "https://soroban-testnet.stellar.org".to_owned(),
                    "configured endpoint",
                ),
                (
                    format!("http://user:secret@{}/v1", primary_rpc.address()),
                    "embedded credentials",
                ),
            ] {
                let err = server
                    .call_stellar_fee_stats(StellarFeeStatsArgs {
                        chain_id: "stellar:testnet".into(),
                        rpc_url: Some(rejected.clone()),
                    })
                    .await
                    .unwrap_err();
                assert_eq!(err.code, rmcp::model::ErrorCode::INVALID_PARAMS);
                let msg = err.to_string();
                assert!(msg.contains(expected_rule), "{rejected}: {msg}");
                assert!(!msg.contains("allow-list"), "{rejected}: {msg}");
                assert!(!msg.contains("secret"), "{rejected}: {msg}");
                assert!(!msg.contains(&rejected), "{rejected}: {msg}");
            }
            assert_eq!(reads.load(Ordering::SeqCst), 2);
            assert_eq!(
                primary_rpc.received_requests().await.unwrap().len(),
                primary_count_before
            );
            assert_eq!(
                secondary_rpc.received_requests().await.unwrap().len(),
                secondary_count_before
            );
            assert_eq!(
                oracle_rpc.received_requests().await.unwrap().len(),
                oracle_count_before
            );

            // Missing credential refuses before any request.
            keyring_core::Entry::new(&entry.service, &entry.account)
                .unwrap()
                .delete_credential()
                .unwrap();
            let missing = server
                .call_stellar_fee_stats(StellarFeeStatsArgs {
                    chain_id: "stellar:testnet".into(),
                    rpc_url: None,
                })
                .await
                .unwrap();
            assert_eq!(missing.is_error, Some(true));
            assert_eq!(
                result_json(&missing)["error"]["code"],
                "auth.keyring_not_found"
            );
            assert_eq!(reads.load(Ordering::SeqCst), 3);
            assert_eq!(
                primary_rpc.received_requests().await.unwrap().len(),
                primary_count_before
            );
        }
    }
}
