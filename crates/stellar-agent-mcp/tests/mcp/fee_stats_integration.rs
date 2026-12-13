//! Integration tests for the `stellar_fee_stats` MCP tool.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "test-only; panics and unwraps acceptable in integration tests"
)]

use serial_test::serial;
use stellar_agent_core::profile::schema::Profile;
use stellar_agent_mcp::server::{StellarFeeStatsArgs, WalletServer};
use stellar_agent_test_support::xdr_fixtures::EchoIdResponder;
use wiremock::matchers::method;
use wiremock::{Mock, MockServer};

fn fee_stat_json(p95: &str) -> serde_json::Value {
    serde_json::json!({
        "max": "1000",
        "min": "100",
        "mode": "100",
        "p10": "100",
        "p20": "110",
        "p30": "120",
        "p40": "130",
        "p50": "140",
        "p60": "150",
        "p70": "160",
        "p80": "170",
        "p90": "180",
        "p95": p95,
        "p99": "250",
        "transactionCount": "12",
        "ledgerCount": "5"
    })
}

fn fee_stats_result() -> serde_json::Value {
    serde_json::json!({
        "sorobanInclusionFee": fee_stat_json("300"),
        "inclusionFee": fee_stat_json("200"),
        "latestLedger": "12345"
    })
}

/// Testnet profile with `engine = Noop` and the given RPC URL for test isolation.
///
/// Explicitly sets `Noop` so `WalletServer::new` succeeds without a signed
/// policy file on disk (`PolicyEngineKind::default()` is `V1`, which requires
/// a signed policy file and a keyring owner-key entry).
fn testnet_profile_with_rpc(rpc_url: &str) -> Profile {
    let mut profile = Profile::builder_testnet("svc", "acct", "n-svc", "n-acct")
        .with_noop_engine()
        .build();
    profile.rpc_url = rpc_url.to_owned();
    profile
}

/// Builds a mainnet profile with `engine = Noop` and the given RPC URL.
///
/// Explicitly sets `Noop` so `WalletServer::new` succeeds without a signed
/// policy file on disk. The Noop policy engine admits this read; configured
/// policy engines can deny read-only tools. `build_policy_engine` must still
/// be able to construct the engine from the profile.
fn mainnet_profile_with_rpc(rpc_url: &str) -> Profile {
    Profile::builder_mainnet(rpc_url, "svc", "acct", "n-svc", "n-acct")
        .with_noop_engine()
        .build()
}

fn call_result_text(result: &rmcp::model::CallToolResult) -> &str {
    result
        .content
        .first()
        .and_then(|content| content.as_text())
        .map(|text| text.text.as_str())
        .unwrap_or("")
}

#[tokio::test]
#[serial]
async fn stellar_fee_stats_uses_context_transport_routes() {
    let home = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
    let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(home.path());
    let primary = MockServer::start().await;
    let secondary = MockServer::start().await;
    for (rpc, ledger) in [(&primary, 111), (&secondary, 222)] {
        let mut result = fee_stats_result();
        result["latestLedger"] = serde_json::json!(ledger);
        Mock::given(method("POST"))
            .respond_with(EchoIdResponder::new(result))
            .mount(rpc)
            .await;
    }
    let mut profile = testnet_profile_with_rpc("https://read.example.invalid/default");
    profile.secondary_rpc_url = Some("https://second.example.invalid/configured".into());
    let server = WalletServer::new_with_selection_and_routes_for_test(
        profile,
        stellar_agent_core::profile::name::ProfileNameSource::Flag,
        home.path(),
        &[
            ("read.example.invalid", &primary.uri()),
            ("second.example.invalid", &secondary.uri()),
        ],
    )
    .unwrap();
    for (input, ledger) in [
        (None, 111),
        (Some("https://second.example.invalid/override?q=1"), 222),
    ] {
        let result = server
            .call_stellar_fee_stats(StellarFeeStatsArgs {
                chain_id: "stellar:testnet".into(),
                rpc_url: input.map(str::to_owned),
            })
            .await
            .unwrap();
        assert_ne!(result.is_error, Some(true), "{}", call_result_text(&result));
        let payload: serde_json::Value = serde_json::from_str(call_result_text(&result)).unwrap();
        assert_eq!(payload["ok"], true);
        assert_eq!(payload["data"]["latest_ledger"], ledger);
        assert_eq!(payload["data"]["inclusion_fee"]["p95"], "200");
        assert_eq!(payload["data"]["soroban_inclusion_fee"]["p95"], "300");
        assert_eq!(payload["data"]["inclusion_fee"]["transaction_count"], 12);
        assert_eq!(payload["data"]["soroban_inclusion_fee"]["ledger_count"], 5);
    }
    for rpc in [&primary, &secondary] {
        let requests = rpc.received_requests().await.unwrap();
        assert_eq!(requests.len(), 1);
        let body: serde_json::Value = serde_json::from_slice(&requests[0].body).unwrap();
        assert_eq!(body["method"], "getFeeStats");
    }
}

#[tokio::test]
#[serial]
async fn stellar_fee_stats_errors_use_shared_envelope() {
    let home = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
    let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(home.path());
    for malformed in [false, true] {
        let rpc = MockServer::start().await;
        Mock::given(method("POST")).respond_with(move |request: &wiremock::Request| {
            let body: serde_json::Value = serde_json::from_slice(&request.body).unwrap();
            let response = if malformed {
                let mut result = fee_stats_result();
                result["inclusionFee"]["p95"] = serde_json::json!("DO-NOT-ECHO");
                serde_json::json!({"jsonrpc":"2.0", "id":body["id"], "result":result})
            } else {
                serde_json::json!({"jsonrpc":"2.0", "id":body["id"], "error":{"code":-32603,
                    "message":"failed https://user:DO-NOT-ECHO@read.example/private?token=DO-NOT-ECHO"}})
            };
            wiremock::ResponseTemplate::new(200).set_body_json(response)
        }).mount(&rpc).await;
        let server = WalletServer::new(testnet_profile_with_rpc(&rpc.uri())).unwrap();
        let result = server
            .call_stellar_fee_stats(StellarFeeStatsArgs {
                chain_id: "stellar:testnet".into(),
                rpc_url: None,
            })
            .await
            .unwrap();
        assert_eq!(result.is_error, Some(true));
        let text = call_result_text(&result);
        assert!(!text.contains("DO-NOT-ECHO"), "{text}");
        let payload: serde_json::Value = serde_json::from_str(text).unwrap();
        assert_eq!(
            payload["error"]["code"],
            if malformed {
                "network.rpc_response_malformed"
            } else {
                "network.rpc_unreachable"
            }
        );
        assert_eq!(rpc.received_requests().await.unwrap().len(), 1);
    }

    for status in [401_u16, 403_u16] {
        let rpc = MockServer::start().await;
        Mock::given(method("POST"))
            .respond_with(wiremock::ResponseTemplate::new(status))
            .expect(1)
            .mount(&rpc)
            .await;
        let server = WalletServer::new(testnet_profile_with_rpc(&rpc.uri())).unwrap();
        let result = server
            .call_stellar_fee_stats(StellarFeeStatsArgs {
                chain_id: "stellar:testnet".into(),
                rpc_url: None,
            })
            .await
            .unwrap();
        assert_eq!(result.is_error, Some(true));
        let payload: serde_json::Value = serde_json::from_str(call_result_text(&result)).unwrap();
        assert_eq!(payload["ok"], false);
        assert_eq!(payload["error"]["code"], "network.rpc_credential_refused");
        rpc.verify().await;
    }
}

#[tokio::test]
#[serial]
async fn balance_fee_read_admission_precedes_inputs() {
    use crate::common::policy_mock::MockPolicyEngine;
    use std::sync::Arc;
    use stellar_agent_core::profile::ProtectionSetting;
    let home = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
    let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(home.path());
    for protected in [false, true] {
        let mut builder =
            Profile::builder_testnet("svc", "acct", "n-svc", "n-acct").with_noop_engine();
        if protected {
            builder = builder.protections(ProtectionSetting::MainnetEquivalent);
        }
        let mut server = WalletServer::new(builder.build()).unwrap();
        server.set_policy_engine_for_test(Arc::new(MockPolicyEngine::deny_no_matching_rule()));
        for chain in ["stellar:mainnet", "stellar:testnet"] {
            let before = stellar_agent_network::client::constructions_on_this_thread();
            let result = server
                .call_stellar_fee_stats(StellarFeeStatsArgs {
                    chain_id: chain.into(),
                    rpc_url: Some("DO-NOT-ECHO %%".into()),
                })
                .await;
            if chain == "stellar:mainnet" {
                let error = result.unwrap_err();
                assert_eq!(error.code, rmcp::model::ErrorCode::INVALID_PARAMS);
                assert!(error.message.contains("chain_id"));
            } else {
                let result = result.unwrap();
                assert_eq!(result.is_error, Some(true));
                let payload: serde_json::Value =
                    serde_json::from_str(call_result_text(&result)).unwrap();
                assert_eq!(payload["error"]["code"], "policy.deny.no_matching_rule");
            }
            assert_eq!(
                stellar_agent_network::client::constructions_on_this_thread(),
                before
            );
        }
    }
}

#[tokio::test]
#[serial(keyring)]
#[serial]
async fn balance_fee_endpoint_binding_matrix() {
    use std::sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    };
    use stellar_agent_core::profile::schema::{
        KeyringEntryRef, PrimaryProviderRecord, RpcCredentialPlacement,
    };
    use stellar_agent_test_support::keyring_mock;
    let home = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
    let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(home.path());
    const VALUE: &str = "synthetic-read-credential";
    for placement in [
        RpcCredentialPlacement::Header {
            name: "X-API-Key".into(),
        },
        RpcCredentialPlacement::Query {
            name: "apikey".into(),
        },
        RpcCredentialPlacement::Path {},
    ] {
        let primary = MockServer::start().await;
        let secondary = MockServer::start().await;
        let oracle = MockServer::start().await;
        for (rpc, ledger) in [(&primary, 111), (&secondary, 222), (&oracle, 333)] {
            let mut result = fee_stats_result();
            result["latestLedger"] = serde_json::json!(ledger);
            Mock::given(method("POST"))
                .respond_with(EchoIdResponder::new(result))
                .mount(rpc)
                .await;
        }
        let reads = Arc::new(AtomicUsize::new(0));
        let other_reads = Arc::new(AtomicUsize::new(0));
        let count = reads.clone();
        let other_count = other_reads.clone();
        let other_count_oracle = other_reads.clone();
        let entry = KeyringEntryRef::new("read-binding", "primary");
        let sec_entry = KeyringEntryRef::new("read-binding", "secondary");
        let oracle_entry = KeyringEntryRef::new("read-binding", "oracle");
        keyring_mock::install_with_read_hooks(vec![
            keyring_mock::ReadHook::new(
                &entry.service,
                &entry.account,
                Arc::new(move || {
                    count.fetch_add(1, Ordering::SeqCst);
                }),
            ),
            keyring_mock::ReadHook::new(
                &sec_entry.service,
                &sec_entry.account,
                Arc::new(move || {
                    other_count.fetch_add(1, Ordering::SeqCst);
                }),
            ),
            keyring_mock::ReadHook::new(
                &oracle_entry.service,
                &oracle_entry.account,
                Arc::new(move || {
                    other_count_oracle.fetch_add(1, Ordering::SeqCst);
                }),
            ),
        ])
        .unwrap();
        for (e, val) in [
            (&entry, VALUE),
            (&sec_entry, "secondary-secret"),
            (&oracle_entry, "oracle-secret"),
        ] {
            keyring_core::Entry::new(&e.service, &e.account)
                .unwrap()
                .set_password(val)
                .unwrap();
        }
        let mut profile = testnet_profile_with_rpc(&primary.uri());
        profile.secondary_rpc_url = Some(secondary.uri());
        profile.oracle_provider_url = Some(url::Url::parse(&oracle.uri()).unwrap());
        let mut providers = stellar_agent_core::profile::schema::Providers::default();
        providers.primary = Some(
            PrimaryProviderRecord::new("Primary", "127.0.0.1")
                .with_credential(entry.clone(), placement.clone()),
        );
        providers.secondary = Some(
            stellar_agent_core::profile::schema::ProviderRecord::new(
                "Secondary",
                "127.0.0.1",
                true,
            )
            .with_credential(sec_entry, placement.clone()),
        );
        providers.oracle = Some(
            stellar_agent_core::profile::schema::ProviderRecord::new("Oracle", "127.0.0.1", true)
                .with_credential(oracle_entry, placement.clone()),
        );
        profile.providers = Some(providers);
        let mut server = WalletServer::new(profile).unwrap();
        server.set_policy_engine_for_test(Arc::new(
            crate::common::policy_mock::MockPolicyEngine::require_approval(),
        ));
        for (input, ledger, credential) in [
            (None, 111, true),
            (Some(primary.uri()), 111, true),
            (Some(format!("{}/changed?q=1", primary.uri())), 111, false),
            (Some(secondary.uri()), 222, false),
            (Some(oracle.uri()), 333, false),
        ] {
            let before = reads.load(Ordering::SeqCst);
            let result = server
                .call_stellar_fee_stats(StellarFeeStatsArgs {
                    chain_id: "stellar:testnet".into(),
                    rpc_url: input,
                })
                .await
                .unwrap();
            assert_ne!(result.is_error, Some(true));
            let payload: serde_json::Value =
                serde_json::from_str(call_result_text(&result)).unwrap();
            assert_eq!(payload["data"]["latest_ledger"], ledger);
            assert_eq!(
                reads.load(Ordering::SeqCst) - before,
                usize::from(credential)
            );
            assert_eq!(
                other_reads.load(Ordering::SeqCst),
                0,
                "secondary and oracle credentials must never be read for fee_stats"
            );
            let requests = match ledger {
                111 => primary.received_requests().await.unwrap(),
                222 => secondary.received_requests().await.unwrap(),
                _ => oracle.received_requests().await.unwrap(),
            };
            let request = requests.last().unwrap();
            let sent = match &placement {
                RpcCredentialPlacement::Header { name } => request
                    .headers
                    .get(name.as_str())
                    .is_some_and(|v| v == VALUE),
                RpcCredentialPlacement::Query { name } => request
                    .url
                    .query_pairs()
                    .any(|(key, value)| key == *name && value == VALUE),
                RpcCredentialPlacement::Path {} => request.url.path().contains(VALUE),
                _ => panic!("unsupported fixture placement"),
            };
            assert_eq!(sent, credential);
        }

        // Coincident role URLs: primary credential still governs on exact match only.
        let mut coincident_profile = testnet_profile_with_rpc(&primary.uri());
        coincident_profile.secondary_rpc_url = Some(primary.uri());
        coincident_profile.oracle_provider_url = Some(url::Url::parse(&primary.uri()).unwrap());
        let mut c_providers = stellar_agent_core::profile::schema::Providers::default();
        c_providers.primary = Some(
            PrimaryProviderRecord::new("Primary", "127.0.0.1")
                .with_credential(entry, placement.clone()),
        );
        coincident_profile.providers = Some(c_providers);
        let c_server = WalletServer::new(coincident_profile).unwrap();
        let before = reads.load(Ordering::SeqCst);
        let ok = c_server
            .call_stellar_fee_stats(StellarFeeStatsArgs {
                chain_id: "stellar:testnet".into(),
                rpc_url: Some(primary.uri()),
            })
            .await
            .unwrap();
        assert_ne!(ok.is_error, Some(true));
        assert_eq!(reads.load(Ordering::SeqCst), before + 1);
        assert_eq!(other_reads.load(Ordering::SeqCst), 0);
        let ok_other = c_server
            .call_stellar_fee_stats(StellarFeeStatsArgs {
                chain_id: "stellar:testnet".into(),
                rpc_url: Some(format!("{}/other", primary.uri())),
            })
            .await
            .unwrap();
        assert_ne!(ok_other.is_error, Some(true));
        assert_eq!(reads.load(Ordering::SeqCst), before + 1);
        assert_eq!(other_reads.load(Ordering::SeqCst), 0);
    }
}

#[tokio::test]
#[serial]
async fn stellar_fee_stats_with_mock_rpc_succeeds() {
    let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
    let _storage_home =
        stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
    let mock_server = MockServer::start().await;
    Mock::given(method("POST"))
        .respond_with(EchoIdResponder::new(fee_stats_result()))
        .mount(&mock_server)
        .await;

    let server =
        WalletServer::new(testnet_profile_with_rpc(&mock_server.uri())).expect("WalletServer::new");
    let result = server
        .call_stellar_fee_stats(StellarFeeStatsArgs {
            chain_id: "stellar:testnet".to_owned(),
            rpc_url: None,
        })
        .await
        .expect("fee stats call should succeed");

    assert_ne!(result.is_error, Some(true));
    let json: serde_json::Value =
        serde_json::from_str(call_result_text(&result)).expect("tool result JSON");
    assert_eq!(
        json.pointer("/data/latest_ledger"),
        Some(&serde_json::json!(12345))
    );
    assert_eq!(
        json.pointer("/data/inclusion_fee/p95"),
        Some(&serde_json::json!("200"))
    );
    assert_eq!(
        json.pointer("/data/soroban_inclusion_fee/p95"),
        Some(&serde_json::json!("300"))
    );
}

#[tokio::test]
#[serial]
async fn stellar_fee_stats_mainnet_read_only_succeeds() {
    let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
    let _storage_home =
        stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
    let mock_server = MockServer::start().await;
    Mock::given(method("POST"))
        .respond_with(EchoIdResponder::new(fee_stats_result()))
        .mount(&mock_server)
        .await;

    for protected in [false, true] {
        let profile = if protected {
            Profile::builder_mainnet(mock_server.uri(), "svc", "acct", "n-svc", "n-acct")
                .protections(stellar_agent_core::profile::ProtectionSetting::MainnetEquivalent)
                .with_noop_engine()
                .build()
        } else {
            mainnet_profile_with_rpc(&mock_server.uri())
        };
        let server = WalletServer::new(profile).expect("WalletServer::new");
        let result = server
            .call_stellar_fee_stats(StellarFeeStatsArgs {
                chain_id: "stellar:mainnet".to_owned(),
                rpc_url: None,
            })
            .await
            .expect("mainnet read-only fee stats call should succeed");

        assert_ne!(result.is_error, Some(true));
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(call_result_text(&result)).unwrap()["data"]["latest_ledger"],
            12345
        );
    }
}

#[tokio::test]
#[serial]
async fn stellar_fee_stats_unconfigured_rpc_url_is_invalid_params() {
    let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
    let _storage_home =
        stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
    let server = WalletServer::new(testnet_profile_with_rpc(
        "https://soroban-testnet.stellar.org",
    ))
    .expect("WalletServer::new");
    let err = server
        .call_stellar_fee_stats(StellarFeeStatsArgs {
            chain_id: "stellar:testnet".to_owned(),
            rpc_url: Some("https://untrusted.example.com".to_owned()),
        })
        .await
        .expect_err("an unconfigured rpc_url must fail");

    assert!(
        err.to_string().contains("invalid rpc_url"),
        "expected invalid rpc_url, got: {err}"
    );
}

fn fee_stats_result_at_ledger(latest_ledger: &str) -> serde_json::Value {
    serde_json::json!({
        "sorobanInclusionFee": fee_stat_json("300"),
        "inclusionFee": fee_stat_json("200"),
        "latestLedger": latest_ledger
    })
}

#[tokio::test]
#[serial]
async fn stellar_fee_stats_accepts_profile_and_oracle_endpoints_and_refuses_unconfigured() {
    use stellar_agent_core::redact::redact_url_authority;
    use stellar_agent_test_support::rejected_value::CREDENTIAL_MARKER;

    let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
    let _storage_home =
        stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());

    let primary_mock = MockServer::start().await;
    Mock::given(method("POST"))
        .respond_with(EchoIdResponder::new(fee_stats_result_at_ledger("11111")))
        .mount(&primary_mock)
        .await;
    let secondary_mock = MockServer::start().await;
    Mock::given(method("POST"))
        .respond_with(EchoIdResponder::new(fee_stats_result_at_ledger("33333")))
        .mount(&secondary_mock)
        .await;
    let oracle_mock = MockServer::start().await;
    Mock::given(method("POST"))
        .respond_with(EchoIdResponder::new(fee_stats_result_at_ledger("22222")))
        .mount(&oracle_mock)
        .await;

    let mut profile = testnet_profile_with_rpc(&format!("{}/v1/rpc", primary_mock.uri()));
    profile.secondary_rpc_url = Some(format!("{}/v2", secondary_mock.uri()));
    profile.oracle_provider_url = Some(
        url::Url::parse(&format!("{}/oracle", oracle_mock.uri())).expect("valid oracle mock URL"),
    );
    let printed_primary = redact_url_authority(&profile.rpc_url);
    assert_eq!(printed_primary, primary_mock.uri());

    let server = WalletServer::new(profile).expect("WalletServer::new");

    // Primary endpoint as printed by `mcp-resource://profiles/<name>` (scheme, host, port).
    let primary_res = server
        .call_stellar_fee_stats(StellarFeeStatsArgs {
            chain_id: "stellar:testnet".to_owned(),
            rpc_url: Some(printed_primary),
        })
        .await
        .expect("profile primary endpoint must be accepted");
    assert_ne!(primary_res.is_error, Some(true));
    let primary_json: serde_json::Value =
        serde_json::from_str(call_result_text(&primary_res)).expect("primary JSON");
    assert_eq!(
        primary_json.pointer("/data/latest_ledger"),
        Some(&serde_json::json!(11111))
    );

    // Secondary endpoint configured on the profile.
    let secondary_res = server
        .call_stellar_fee_stats(StellarFeeStatsArgs {
            chain_id: "stellar:testnet".to_owned(),
            rpc_url: Some(secondary_mock.uri()),
        })
        .await
        .expect("profile secondary endpoint must be accepted");
    assert_ne!(secondary_res.is_error, Some(true));
    let secondary_json: serde_json::Value =
        serde_json::from_str(call_result_text(&secondary_res)).expect("secondary JSON");
    assert_eq!(
        secondary_json.pointer("/data/latest_ledger"),
        Some(&serde_json::json!(33333))
    );

    // Oracle endpoint configured on the profile.
    let oracle_res = server
        .call_stellar_fee_stats(StellarFeeStatsArgs {
            chain_id: "stellar:testnet".to_owned(),
            rpc_url: Some(oracle_mock.uri()),
        })
        .await
        .expect("profile oracle endpoint must be accepted");
    assert_ne!(oracle_res.is_error, Some(true));
    let oracle_json: serde_json::Value =
        serde_json::from_str(call_result_text(&oracle_res)).expect("oracle JSON");
    assert_eq!(
        oracle_json.pointer("/data/latest_ledger"),
        Some(&serde_json::json!(22222))
    );

    // Hosts the profile does not configure, public RPC hosts among them,
    // refuse with invalid_params, naming the rule and never the URL or a host list.
    for rejected in [
        format!("https://untrusted.example.com/{CREDENTIAL_MARKER}"),
        "https://soroban-testnet.stellar.org".to_owned(),
        "https://mainnet.sorobanrpc.com".to_owned(),
    ] {
        let err = server
            .call_stellar_fee_stats(StellarFeeStatsArgs {
                chain_id: "stellar:testnet".to_owned(),
                rpc_url: Some(rejected.clone()),
            })
            .await
            .expect_err("unconfigured rpc_url must fail");
        assert_eq!(err.code, rmcp::model::ErrorCode::INVALID_PARAMS);
        let msg = err.to_string();
        assert!(
            msg.contains("configured endpoint"),
            "expected configured-endpoint rule in refusal for {rejected}, got: {msg}"
        );
        assert!(
            !msg.contains("allow-list"),
            "must not name allow-list: {msg}"
        );
        assert!(
            !msg.contains("untrusted.example.com"),
            "must not echo host: {msg}"
        );
        assert!(
            !msg.contains(CREDENTIAL_MARKER),
            "must not echo URL path: {msg}"
        );
        assert!(
            !msg.contains("soroban-testnet.stellar.org"),
            "must not name a host list: {msg}"
        );
        assert!(
            !msg.contains("mainnet.sorobanrpc.com"),
            "must not name a host list: {msg}"
        );
    }
}
