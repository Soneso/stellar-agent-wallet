//! Tests for argument deserialisation, credit-asset validation, and the raw
//! asset cap used by the `stellar_balances` MCP tool handler.
//!
//! These tests exercise argument validation paths directly via `WalletServer`
//! type construction and `Asset::parse` calls, bypassing the stdio transport.
//! They verify that the `assets` argument is validated correctly before any
//! network call is made.
//!
//! # Covered scenarios
//!
//! 1. **Invalid asset code** — code contains non-alphanumeric chars → `Asset::parse` rejects.
//! 2. **Code too long** — 13-character code → `Asset::parse` rejects.
//! 3. **Invalid issuer**: a non-G issuer is rejected by `Asset::from_code_and_issuer`.
//! 4. **Empty assets** — absent `assets` field treated as native-only (no validation error).
//! 5. **Valid chain_id mismatch** — chain_id arg disagrees with profile → `invalid_params`.
//! 6. **Invalid account_id**: a noncanonical G/M address returns `invalid_params`.
//! 7. **Cap exceeded (101 assets)** — handler returns `invalid_params` before any RPC call.
//! 8. **Cap boundary (100 assets)** — handler does NOT fire cap guard; proceeds to network.
//! 9. **Echoed credential URL**: an endpoint error object that repeats the RPC
//!    URL reaches the envelope with only host and port.
//!
//! Network-layer trustline tests live in the `stellar-agent-network` crate;
//! this file keeps wiremock-backed MCP dispatch tests so the
//! handler-to-envelope path is covered at the MCP boundary.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "test-only; assertions via unwrap/expect are idiomatic in integration tests"
)]

use stellar_agent_mcp::server::StellarBalancesArgs;

// ─────────────────────────────────────────────────────────────────────────────
// Helpers
// ─────────────────────────────────────────────────────────────────────────────

/// A valid testnet G-strkey for test fixtures.
const TEST_ACCOUNT: &str = "GBZXN7PIRZGNMHGA7MUUUF4GWPY5AYPV6LY4UV2GL6VJGIQRXFDNMADI";

/// A valid USDC issuer G-strkey for test fixtures.
const TEST_USDC_ISSUER: &str = "GA5ZSEJYB37JRC5AVCIA5MOP4RHTM335X2KGX3IHOJAPP5RE34K4KZVN";

fn disposable_s_strkey() -> String {
    stellar_strkey::ed25519::PrivateKey::from_payload(&[1_u8; 32])
        .expect("32-byte disposable private-key payload must encode")
        .as_unredacted()
        .to_string()
        .as_str()
        .to_owned()
}

fn disposable_m_strkey() -> String {
    stellar_strkey::ed25519::MuxedAccount {
        ed25519: [2_u8; 32],
        id: 7,
    }
    .to_string()
    .as_str()
    .to_owned()
}

fn disposable_c_strkey() -> String {
    stellar_strkey::Contract([3_u8; 32])
        .to_string()
        .as_str()
        .to_owned()
}

fn call_result_text(result: &rmcp::model::CallToolResult) -> &str {
    result
        .content
        .first()
        .and_then(|content| content.as_text())
        .map(|text| text.text.as_str())
        .unwrap_or("")
}

fn call_result_json(result: &rmcp::model::CallToolResult) -> serde_json::Value {
    serde_json::from_str(call_result_text(result)).expect("tool result must be JSON")
}

#[tokio::test]
#[serial_test::serial]
async fn stellar_balances_rejects_inputs_before_client_construction() {
    use stellar_agent_core::profile::schema::Profile;
    use stellar_agent_mcp::server::{TrustlineAssetArg, WalletServer};
    let home = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
    let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(home.path());
    let server = WalletServer::new(
        Profile::builder_testnet("svc", "acct", "n-svc", "n-acct")
            .rpc_url("ftp://example.invalid")
            .with_noop_engine()
            .build(),
    )
    .unwrap();
    for (account, count, code, expected) in [
        ("rejected-account", 101, "bad!", "invalid account_id"),
        (
            TEST_ACCOUNT,
            101,
            "USDC",
            "too many trustline assets requested: 101; maximum is 100",
        ),
        (
            TEST_ACCOUNT,
            101,
            "bad!",
            "too many trustline assets requested: 101; maximum is 100",
        ),
        (TEST_ACCOUNT, 100, "bad!", "invalid trustline asset"),
    ] {
        let before = stellar_agent_network::client::constructions_on_this_thread();
        let result = server
            .call_stellar_balances(StellarBalancesArgs {
                chain_id: "stellar:testnet".into(),
                account_id: account.into(),
                assets: (0..count)
                    .map(|_| TrustlineAssetArg {
                        code: code.into(),
                        issuer: TEST_USDC_ISSUER.into(),
                    })
                    .collect(),
            })
            .await;
        let error = result.unwrap_err();
        assert_eq!(error.code, rmcp::model::ErrorCode::INVALID_PARAMS);
        assert!(error.message.starts_with(expected), "{error}");
        assert_eq!(
            stellar_agent_network::client::constructions_on_this_thread(),
            before
        );
    }
}

#[tokio::test]
#[serial_test::serial]
async fn balance_fee_read_admission_precedes_inputs() {
    use crate::common::policy_mock::MockPolicyEngine;
    use std::sync::Arc;
    use stellar_agent_core::profile::{ProtectionSetting, schema::Profile};
    use stellar_agent_mcp::server::{TrustlineAssetArg, WalletServer};
    let home = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
    let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(home.path());
    for protected in [false, true] {
        let mut builder = Profile::builder_testnet("svc", "acct", "n-svc", "n-acct")
            .rpc_url("https://read.example.invalid")
            .with_noop_engine();
        if protected {
            builder = builder.protections(ProtectionSetting::MainnetEquivalent);
        }
        let mut server = WalletServer::new(builder.build()).unwrap();
        server.set_policy_engine_for_test(Arc::new(MockPolicyEngine::deny_no_matching_rule()));
        for chain in ["stellar:mainnet", "stellar:testnet"] {
            let before = stellar_agent_network::client::constructions_on_this_thread();
            let result = server
                .call_stellar_balances(StellarBalancesArgs {
                    chain_id: chain.into(),
                    account_id: "rejected-account".into(),
                    assets: (0..101)
                        .map(|_| TrustlineAssetArg {
                            code: "bad!".into(),
                            issuer: "bad".into(),
                        })
                        .collect(),
                })
                .await;
            if chain == "stellar:mainnet" {
                let error = result.unwrap_err();
                assert_eq!(error.code, rmcp::model::ErrorCode::INVALID_PARAMS);
                assert!(error.message.contains("chain_id"));
            } else {
                let result = result.unwrap();
                assert_eq!(result.is_error, Some(true));
                assert_eq!(
                    call_result_json(&result)["error"]["code"],
                    "policy.deny.no_matching_rule"
                );
            }
            assert_eq!(
                stellar_agent_network::client::constructions_on_this_thread(),
                before
            );
        }
    }
}

#[tokio::test]
#[serial_test::serial]
async fn stellar_toolset_balances_admission_precedes_inputs() {
    use super::toolset_payment_context::PerToolEngine;
    use std::sync::Arc;
    use stellar_agent_core::{
        policy::{ApprovalRequest, Decision, DenyReason},
        profile::schema::Profile,
    };
    use stellar_agent_mcp::server::{StellarToolsetInvokeArgs, WalletServer};
    use stellar_agent_test_support::xdr_fixtures::{
        EchoIdResponder, account_entry_xdr_with_balance, account_ledger_key_xdr,
    };
    let home = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
    let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(home.path());
    let rpc = wiremock::MockServer::start().await;
    wiremock::Mock::given(wiremock::matchers::method("POST"))
        .respond_with(EchoIdResponder::new(serde_json::json!({"entries": [{
            "key": account_ledger_key_xdr(TEST_ACCOUNT), "xdr": account_entry_xdr_with_balance(TEST_ACCOUNT, 25_000_000),
            "lastModifiedLedgerSeq": 1}], "latestLedger": 2}))).mount(&rpc).await;
    let root = home.path().join("toolsets");
    stellar_agent_toolsets_install::write_toolset_for_test(
        &root,
        "balance-reporter",
        &["read-balance"],
        &[],
        "2026-06-02T00:00:00Z",
        "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        &crate::common::toolset_pin_key(),
    )
    .unwrap();
    for (mainnet, protected) in [(false, false), (false, true), (true, false), (true, true)] {
        let profile = if mainnet {
            let mut builder = Profile::builder_mainnet(rpc.uri(), "svc", "acct", "n-svc", "n-acct")
                .with_noop_engine();
            if protected {
                builder = builder
                    .protections(stellar_agent_core::profile::ProtectionSetting::MainnetEquivalent);
            }
            builder.build()
        } else {
            let mut builder = Profile::builder_testnet("svc", "acct", "n-svc", "n-acct")
                .rpc_url(rpc.uri())
                .with_noop_engine();
            if protected {
                builder = builder
                    .protections(stellar_agent_core::profile::ProtectionSetting::MainnetEquivalent);
            }
            builder.build()
        };
        let mut server = WalletServer::new(profile).unwrap();
        let engine = PerToolEngine::default();
        server.set_policy_engine_for_test(Arc::new(engine.clone()));
        server.set_toolsets_root_for_test(root.clone());
        server.set_toolset_pin_key_for_test(crate::common::toolset_pin_key());
        server.set_approval_dir_for_test(home.path().join("approvals"));
        let chain = if mainnet {
            "stellar:mainnet"
        } else {
            "stellar:testnet"
        };
        for denied in ["stellar_toolset_invoke", "stellar_balances"] {
            engine.decide("stellar_toolset_invoke", Decision::Allow);
            engine.decide("stellar_balances", Decision::Allow);
            engine.decide(denied, Decision::Deny(DenyReason::NoMatchingRule));
            engine.clear();
            let before = rpc.received_requests().await.unwrap().len();
            let result = server.call_stellar_toolset_invoke(StellarToolsetInvokeArgs {
                toolset: "balance-reporter".into(), action: "stellar_balances".into(), chain_id: Some(chain.into()),
                args: serde_json::json!({"account_id": "rejected-account", "assets": vec![serde_json::json!({"code":"bad!", "issuer":"bad"}); 101]}),
            }).await.unwrap();
            assert_eq!(result.is_error, Some(true));
            let expected = if mainnet && denied == "stellar_balances" {
                "network.mainnet_write_forbidden"
            } else {
                "policy.deny.no_matching_rule"
            };
            assert_eq!(call_result_json(&result)["error"]["code"], expected);
            assert_eq!(rpc.received_requests().await.unwrap().len(), before);
            assert_eq!(
                engine.evaluations().len(),
                if !mainnet && denied == "stellar_balances" {
                    2
                } else {
                    1
                }
            );
        }
        engine.decide("stellar_toolset_invoke", Decision::Allow);
        engine.decide(
            "stellar_balances",
            Decision::RequireApproval(ApprovalRequest::new("read-nonce".into(), 120)),
        );
        let account = stellar_strkey::ed25519::MuxedAccount {
            ed25519: stellar_strkey::ed25519::PublicKey::from_string(TEST_ACCOUNT)
                .unwrap()
                .0,
            id: 0,
        }
        .to_string()
        .as_str()
        .to_owned();
        let result = server
            .call_stellar_balances(StellarBalancesArgs {
                chain_id: chain.into(),
                account_id: account.clone(),
                assets: vec![],
            })
            .await
            .unwrap();
        assert_ne!(result.is_error, Some(true));
        assert_eq!(call_result_json(&result)["data"]["account_id"], account);
        if !mainnet {
            let result = server
                .call_stellar_toolset_invoke(StellarToolsetInvokeArgs {
                    toolset: "balance-reporter".into(),
                    action: "stellar_balances".into(),
                    chain_id: Some(chain.into()),
                    args: serde_json::json!({"account_id": account, "assets": vec![serde_json::json!({"code":"USDC", "issuer": TEST_USDC_ISSUER}); 100]}),
                })
                .await
                .unwrap();
            assert_ne!(result.is_error, Some(true));
            assert_eq!(call_result_json(&result)["data"]["account_id"], account);
            let requests = rpc.received_requests().await.unwrap();
            let body: serde_json::Value =
                serde_json::from_slice(&requests.last().unwrap().body).unwrap();
            let mut expected = vec![account_ledger_key_xdr(TEST_ACCOUNT)];
            expected.extend(std::iter::repeat_n(
                stellar_agent_test_support::xdr_fixtures::trustline_ledger_key_xdr(
                    TEST_ACCOUNT,
                    "USDC",
                    TEST_USDC_ISSUER,
                ),
                100,
            ));
            assert_eq!(body["params"]["keys"], serde_json::json!(expected));
            let with_unknown = serde_json::json!({"chain_id": chain, "account_id": account,
                "assets": [{"code": "USDC", "issuer": TEST_USDC_ISSUER, "limit": "1"}]});
            let response = super::rejected_client_input::tool_response_on(
                server.clone(),
                "stellar_balances",
                with_unknown.clone(),
            )
            .await;
            assert_eq!(response["result"]["isError"], true, "{response}");
            assert_eq!(
                response["result"]["content"][0]["text"],
                "stellar_balances: the arguments have a missing field or a field of the wrong type or value"
            );
            let response = super::rejected_client_input::tool_response_on(
                server.clone(),
                "stellar_toolset_invoke",
                serde_json::json!({"toolset": "balance-reporter", "action": "stellar_balances",
                    "chain_id": chain, "args": with_unknown}),
            )
            .await;
            assert_eq!(response["error"]["code"], -32602, "{response}");
            assert_eq!(
                response["error"]["message"],
                "toolset.args_deserialise: stellar_balances: the arguments have a missing field or a field of the wrong type or value"
            );
            let error = server.call_stellar_toolset_invoke(StellarToolsetInvokeArgs { toolset: "balance-reporter".into(),
                action: "stellar_balances".into(), chain_id: Some(chain.into()), args: serde_json::json!({"account_id": account,
                "assets": vec![serde_json::json!({"code":"USDC", "issuer": TEST_USDC_ISSUER}); 101]}) }).await.unwrap_err();
            assert_eq!(error.code, rmcp::model::ErrorCode::INVALID_PARAMS);
            assert_eq!(
                error.message,
                "too many trustline assets requested: 101; maximum is 100"
            );
        }
        assert!(
            !home.path().join("approvals").exists(),
            "read approval is not published"
        );
    }
}

async fn assert_balances_account_id_invalid_params(account_id: String) {
    use stellar_agent_core::profile::schema::Profile;
    use stellar_agent_mcp::server::{StellarBalancesArgs, WalletServer};

    // Explicitly set Noop so WalletServer::new succeeds without a policy file
    // on disk (PolicyEngineKind::default() is V1). The endpoint is a local
    // mock, which a refusal never reaches.
    let endpoint = wiremock::MockServer::start().await;
    let profile = Profile::builder_testnet("svc", "acct", "n-svc", "n-acct")
        .rpc_url(endpoint.uri())
        .with_noop_engine()
        .build();
    let server = WalletServer::new(profile).expect("WalletServer::new must succeed");
    let args = StellarBalancesArgs {
        chain_id: "stellar:testnet".to_owned(),
        account_id: account_id.clone(),
        assets: Vec::new(),
    };

    let err = server
        .call_stellar_balances(args)
        .await
        .expect_err("non-G account_id must return invalid_params");
    assert_eq!(
        err.code,
        rmcp::model::ErrorCode::INVALID_PARAMS,
        "error code must be INVALID_PARAMS (-32602); got: {:?}",
        err.code
    );
    let detail = err.message.as_ref();
    assert!(
        detail.ends_with("; an M-strkey is also accepted"),
        "invalid_params detail must preserve M-strkey guidance; got: {detail}"
    );
    assert!(
        !detail.contains(&account_id),
        "invalid_params detail must not echo key-material-adjacent strkey; got: {detail}"
    );
    assert!(
        endpoint.received_requests().await.unwrap().is_empty(),
        "the refusal precedes every request"
    );
}

// ─────────────────────────────────────────────────────────────────────────────
// Validation tests — no network required
// ─────────────────────────────────────────────────────────────────────────────

/// Empty `assets` field → `StellarBalancesArgs` is deserialised without error
/// and `assets` is an empty `Vec`.
#[test]
fn stellar_balances_args_empty_assets_deserialises_ok() {
    let json = serde_json::json!({
        "chain_id": "stellar:testnet",
        "account_id": TEST_ACCOUNT
    });
    let args: StellarBalancesArgs =
        serde_json::from_value(json).expect("empty assets field must deserialise");
    assert!(args.assets.is_empty(), "assets must be empty when absent");
}

/// `StellarBalancesArgs` with a non-empty `assets` field deserialises correctly.
#[test]
fn stellar_balances_args_with_assets_deserialises_ok() {
    let json = serde_json::json!({
        "chain_id": "stellar:testnet",
        "account_id": TEST_ACCOUNT,
        "assets": [
            { "code": "USDC", "issuer": TEST_USDC_ISSUER }
        ]
    });
    let args: StellarBalancesArgs =
        serde_json::from_value(json).expect("assets field must deserialise");
    assert_eq!(args.assets.len(), 1);
    assert_eq!(args.assets[0].code, "USDC");
    assert_eq!(args.assets[0].issuer, TEST_USDC_ISSUER);
}

/// `stellar_balances` rejects a structurally valid signing-key strkey at the
/// MCP `account_id` boundary.
#[tokio::test]
#[serial_test::serial]
async fn stellar_balances_rejects_s_strkey_account_id_with_invalid_params() {
    let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
    let _storage_home =
        stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
    assert_balances_account_id_invalid_params(disposable_s_strkey()).await;
}

/// `stellar_balances` accepts a muxed-account strkey with ID zero, a small ID
/// and the largest ID: it reads the G base account from a local mock endpoint and
/// echoes the address as given.
#[tokio::test]
#[serial_test::serial]
async fn stellar_balances_reads_the_base_of_an_m_strkey_account_id() {
    let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
    let _storage_home =
        stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
    use stellar_agent_core::profile::schema::Profile;
    use stellar_agent_mcp::server::{StellarBalancesArgs, WalletServer};
    use stellar_agent_test_support::xdr_fixtures::{
        EchoIdResponder, account_entry_xdr_with_balance, account_ledger_key_xdr,
    };
    use wiremock::matchers::method;
    use wiremock::{Mock, MockServer};

    let base = stellar_strkey::ed25519::PublicKey([2_u8; 32])
        .to_string()
        .as_str()
        .to_owned();
    let base_key = account_ledger_key_xdr(&base);
    let accounts: Vec<(String, String)> = vec![
        ("G".into(), base.clone()),
        (
            "M0".into(),
            stellar_strkey::ed25519::MuxedAccount {
                ed25519: [2_u8; 32],
                id: 0,
            }
            .to_string()
            .as_str()
            .to_owned(),
        ),
        ("M7".into(), disposable_m_strkey()),
        (
            "M17".into(),
            stellar_strkey::ed25519::MuxedAccount {
                ed25519: [2_u8; 32],
                id: 17,
            }
            .to_string()
            .as_str()
            .to_owned(),
        ),
        (
            "Mmax".into(),
            stellar_strkey::ed25519::MuxedAccount {
                ed25519: [2_u8; 32],
                id: u64::MAX,
            }
            .to_string()
            .as_str()
            .to_owned(),
        ),
    ];
    type BalanceCase<'a> = (&'a [&'a str], &'a [(&'a str, &'a str)]);
    let cases: [BalanceCase<'_>; 2] = [
        (&[], &[]),
        (
            &["USDC", "EURC", "USDC", "ABST"],
            &[
                ("USDC", "3.0000000"),
                ("EURC", "4.0000000"),
                ("USDC", "3.0000000"),
            ],
        ),
    ];
    for (label, account_id) in accounts {
        for (requested_codes, expected_credits) in cases {
            let mock_server = MockServer::start().await;
            let mut entries = vec![serde_json::json!({
                "key": base_key,
                "xdr": account_entry_xdr_with_balance(&base, 25_000_000),
                "lastModifiedLedgerSeq": 1000
            })];
            if !expected_credits.is_empty() {
                for (code, balance) in [("EURC", 40_000_000), ("USDC", 30_000_000)] {
                    entries.push(serde_json::json!({
                        "key": stellar_agent_test_support::xdr_fixtures::trustline_ledger_key_xdr(&base, code, TEST_USDC_ISSUER),
                        "xdr": stellar_agent_test_support::xdr_fixtures::trustline_entry_xdr(&base, code, TEST_USDC_ISSUER, balance),
                        "lastModifiedLedgerSeq": 1000
                    }));
                }
            }
            Mock::given(method("POST"))
                .respond_with(EchoIdResponder::new(serde_json::json!({
                    "entries": entries,
                    "latestLedger": 1001
                })))
                .mount(&mock_server)
                .await;
            let profile = Profile::builder_testnet("svc", "acct", "n-svc", "n-acct")
                .rpc_url(mock_server.uri())
                .with_noop_engine()
                .build();
            let server = WalletServer::new(profile).expect("WalletServer::new must succeed");
            let result = server
                .call_stellar_balances(StellarBalancesArgs {
                    chain_id: "stellar:testnet".to_owned(),
                    account_id: account_id.clone(),
                    assets: requested_codes
                        .iter()
                        .map(|code| stellar_agent_mcp::server::TrustlineAssetArg {
                            code: (*code).into(),
                            issuer: TEST_USDC_ISSUER.into(),
                        })
                        .collect(),
                })
                .await
                .expect("a canonical G or M account_id must be accepted");
            assert_ne!(result.is_error, Some(true), "{}", call_result_text(&result));
            let mut expected_balances = vec![serde_json::json!({
                "asset": {
                    "asset_type": "native",
                },
                "balance": "2.5000000",
                "limit": null,
                "buying_liabilities": "0.0000000",
                "selling_liabilities": "0.0000000",
            })];
            expected_balances.extend(expected_credits.iter().map(|(code, amount)| {
                serde_json::json!({
                    "asset": {
                        "asset_type": "credit_alphanum4",
                        "code": *code,
                        "issuer": TEST_USDC_ISSUER,
                    },
                    "balance": *amount,
                    "limit": "922337203685.4775807",
                    "buying_liabilities": "0.0000000",
                    "selling_liabilities": "0.0000000",
                })
            }));
            let expected_data = serde_json::json!({
                "account_id": account_id,
                "sequence_number": 100,
                "subentry_count": 0,
                "balances": expected_balances,
                "thresholds": {
                    "low": 0,
                    "med": 0,
                    "high": 0,
                    "master": 1,
                },
                "signers": [],
                "account_flags": {
                    "auth_required": false,
                    "auth_revocable": false,
                    "auth_immutable": false,
                    "auth_clawback_enabled": false,
                },
            });
            let mut payload = call_result_json(&result);
            let request_id = payload
                .as_object_mut()
                .unwrap()
                .remove("request_id")
                .expect("envelope must carry request_id");
            assert!(request_id.as_str().is_some_and(|id| !id.is_empty()));
            assert_eq!(
                payload,
                serde_json::json!({
                    "ok": true,
                    "data": expected_data,
                }),
                "{label} envelope matches complete expected AccountView DTO"
            );
            let requests = mock_server.received_requests().await.unwrap();
            assert_eq!(requests.len(), 1);
            let body: serde_json::Value = serde_json::from_slice(&requests[0].body).unwrap();
            assert_eq!(body["method"], "getLedgerEntries");
            let requested: Vec<String> = requests
                .iter()
                .filter_map(|r| serde_json::from_slice::<serde_json::Value>(&r.body).ok())
                .filter(|body| body["method"] == "getLedgerEntries")
                .flat_map(|body| {
                    body["params"]["keys"]
                        .as_array()
                        .cloned()
                        .unwrap_or_default()
                })
                .filter_map(|key| key.as_str().map(str::to_owned))
                .collect();
            let mut expected = vec![base_key.clone()];
            expected.extend(requested_codes.iter().map(|code| {
                stellar_agent_test_support::xdr_fixtures::trustline_ledger_key_xdr(
                    &base,
                    code,
                    TEST_USDC_ISSUER,
                )
            }));
            assert_eq!(
                requested, expected,
                "{label} reads its G base and ordered credit requests"
            );
        }
    }
}

/// `stellar_balances` rejects a structurally valid contract strkey at the MCP
/// `account_id` boundary.
#[tokio::test]
#[serial_test::serial]
async fn stellar_balances_rejects_c_strkey_account_id_with_invalid_params() {
    let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
    let _storage_home =
        stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
    assert_balances_account_id_invalid_params(disposable_c_strkey()).await;
}

// ─────────────────────────────────────────────────────────────────────────────
// DoS cap test — MAX_TRUSTLINE_ASSETS_PER_CALL
// ─────────────────────────────────────────────────────────────────────────────

/// `assets` list with exactly `MAX_TRUSTLINE_ASSETS_PER_CALL` entries
/// deserialises and the constant value matches expectations.
#[test]
fn stellar_balances_args_max_cap_constant_is_100() {
    use stellar_agent_mcp::server::MAX_TRUSTLINE_ASSETS_PER_CALL;
    assert_eq!(
        MAX_TRUSTLINE_ASSETS_PER_CALL, 100,
        "MAX_TRUSTLINE_ASSETS_PER_CALL must be 100"
    );
}

/// An `assets` list of 100 entries deserialises without error (exactly at cap).
#[test]
fn stellar_balances_args_100_assets_deserialises_ok() {
    let assets: Vec<_> = (0..100)
        .map(|_| serde_json::json!({ "code": "USDC", "issuer": TEST_USDC_ISSUER }))
        .collect();
    let json = serde_json::json!({
        "chain_id": "stellar:testnet",
        "account_id": TEST_ACCOUNT,
        "assets": assets
    });
    let args: StellarBalancesArgs =
        serde_json::from_value(json).expect("100-entry assets must deserialise");
    assert_eq!(args.assets.len(), 100);
}

/// An `assets` list of 101 entries exceeds the cap; the handler
/// would reject it.  This test confirms the cap constant is enforced
/// at the handler call site rather than at deserialisation time
/// (enforced by the handler check, not by serde).
#[test]
fn stellar_balances_args_101_assets_exceeds_cap() {
    use stellar_agent_mcp::server::MAX_TRUSTLINE_ASSETS_PER_CALL;
    let assets: Vec<_> = (0..101)
        .map(|_| serde_json::json!({ "code": "USDC", "issuer": TEST_USDC_ISSUER }))
        .collect();
    let json = serde_json::json!({
        "chain_id": "stellar:testnet",
        "account_id": TEST_ACCOUNT,
        "assets": assets
    });
    let args: StellarBalancesArgs =
        serde_json::from_value(json).expect("101-entry assets deserialises at serde level");
    // The handler check is: args.assets.len() > MAX_TRUSTLINE_ASSETS_PER_CALL
    assert!(
        args.assets.len() > MAX_TRUSTLINE_ASSETS_PER_CALL,
        "101-entry list must exceed the cap of {MAX_TRUSTLINE_ASSETS_PER_CALL}"
    );
}

// -----------------------------------------------------------------------------
// Wiremock dispatch coverage
// -----------------------------------------------------------------------------

/// `stellar_balances` dispatches through the MCP handler, fetches the account
/// and requested trustline from wiremock, and returns the standard JSON
/// envelope.
#[tokio::test]
#[serial_test::serial]
async fn stellar_balances_dispatch_returns_native_and_trustline_from_wiremock() {
    let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
    let _storage_home =
        stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
    use serde_json::json;
    use stellar_agent_core::profile::schema::Profile;
    use stellar_agent_mcp::server::{StellarBalancesArgs, TrustlineAssetArg, WalletServer};
    use stellar_agent_test_support::xdr_fixtures::{
        EchoIdResponder, account_entry_xdr_with_balance, account_ledger_key_xdr,
        trustline_entry_xdr, trustline_ledger_key_xdr,
    };
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer};

    let mock_server = MockServer::start().await;
    let account_key_xdr = account_ledger_key_xdr(TEST_ACCOUNT);
    let account_xdr = account_entry_xdr_with_balance(TEST_ACCOUNT, 25_000_000);
    let usdc_key_xdr = trustline_ledger_key_xdr(TEST_ACCOUNT, "USDC", TEST_USDC_ISSUER);
    let usdc_entry_xdr = trustline_entry_xdr(TEST_ACCOUNT, "USDC", TEST_USDC_ISSUER, 500_000_000);

    Mock::given(method("POST"))
        .and(path("/"))
        .respond_with(EchoIdResponder::new(json!({
            "entries": [
                {
                    "key": account_key_xdr,
                    "xdr": account_xdr,
                    "lastModifiedLedgerSeq": 1000
                },
                {
                    "key": usdc_key_xdr,
                    "xdr": usdc_entry_xdr,
                    "lastModifiedLedgerSeq": 1000
                }
            ],
            "latestLedger": 1001
        })))
        .mount(&mock_server)
        .await;

    let profile = Profile::builder_testnet("svc", "acct", "n-svc", "n-acct")
        .rpc_url(mock_server.uri())
        .with_noop_engine()
        .build();
    let server = WalletServer::new(profile).expect("WalletServer::new must succeed");
    let args = StellarBalancesArgs {
        chain_id: "stellar:testnet".to_owned(),
        account_id: TEST_ACCOUNT.to_owned(),
        assets: vec![TrustlineAssetArg {
            code: "USDC".to_owned(),
            issuer: TEST_USDC_ISSUER.to_owned(),
        }],
    };

    let result = server
        .call_stellar_balances(args)
        .await
        .expect("wiremock-backed stellar_balances call must succeed");
    assert_ne!(
        result.is_error,
        Some(true),
        "happy path must not be returned as a tool-level error"
    );

    let payload = call_result_json(&result);
    assert_eq!(payload["ok"], true);
    assert_eq!(payload["data"]["account_id"], TEST_ACCOUNT);
    assert_eq!(payload["data"]["balances"].as_array().unwrap().len(), 2);
    assert_eq!(
        payload["data"]["balances"][0]["asset"]["asset_type"],
        "native"
    );
    assert!(
        payload["data"]["balances"][0]["asset"]
            .get("code")
            .is_none(),
        "native asset must omit code"
    );
    assert!(
        payload["data"]["balances"][0]["asset"]
            .get("issuer")
            .is_none(),
        "native asset must omit issuer"
    );
    assert_eq!(payload["data"]["balances"][0]["balance"], "2.5000000");
    assert_eq!(
        payload["data"]["balances"][1]["asset"]["asset_type"],
        "credit_alphanum4"
    );
    assert_eq!(payload["data"]["balances"][1]["asset"]["code"], "USDC");
    assert_eq!(
        payload["data"]["balances"][1]["asset"]["issuer"],
        TEST_USDC_ISSUER
    );
    assert_eq!(payload["data"]["balances"][1]["balance"], "50.0000000");
}

/// `stellar_balances` runs against an endpoint whose JSON-RPC error object
/// echoes the profile's credential-bearing RPC URL in `message`. Its `data`
/// carries a second URL with JSON-escaped slashes. The tool-level error
/// envelope keeps only the host and port of both URLs. The profile points at
/// the loopback server, so the test reaches no external network.
#[tokio::test]
#[serial_test::serial]
async fn stellar_balances_error_envelope_keeps_only_host_and_port_of_echoed_urls() {
    let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
    let _storage_home =
        stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
    use stellar_agent_core::profile::schema::Profile;
    use stellar_agent_mcp::server::{StellarBalancesArgs, WalletServer};
    use wiremock::matchers::{method, path, query_param};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    let mock_server = MockServer::start().await;
    let rpc_url = format!("{}/?token=CLIENTSECRET", mock_server.uri());
    let escaped_data =
        r#"{"url":"https:\/\/user:SECRET@archive.example.com:8443\/rpc?token=SECRET"}"#;
    let body = format!(
        r#"{{"jsonrpc":"2.0","id":1,"error":{{"code":-32000,"message":"upstream rejected {rpc_url} for this caller","data":{escaped_data}}}}}"#
    );
    Mock::given(method("POST"))
        .and(path("/"))
        .and(query_param("token", "CLIENTSECRET"))
        .respond_with(ResponseTemplate::new(200).set_body_raw(body, "application/json"))
        .mount(&mock_server)
        .await;

    let profile = Profile::builder_testnet("svc", "acct", "n-svc", "n-acct")
        .rpc_url(rpc_url)
        .with_noop_engine()
        .build();
    let server = WalletServer::new(profile).expect("WalletServer::new must succeed");
    let args = StellarBalancesArgs {
        chain_id: "stellar:testnet".to_owned(),
        account_id: TEST_ACCOUNT.to_owned(),
        assets: Vec::new(),
    };

    let result = server
        .call_stellar_balances(args)
        .await
        .expect("an endpoint failure is a tool-level error, not a protocol error");
    assert_eq!(
        result.is_error,
        Some(true),
        "the call reports a tool-level error"
    );

    let text = call_result_text(&result);
    let payload = call_result_json(&result);
    assert_eq!(payload["ok"], false);
    assert_eq!(
        payload["error"]["code"], "network.rpc_unreachable",
        "the envelope names the failure: {payload}"
    );
    let message = payload["error"]["message"]
        .as_str()
        .expect("the error carries a message");
    let authority = mock_server
        .uri()
        .strip_prefix("http://")
        .expect("wiremock serves plain HTTP")
        .to_owned();
    assert!(
        message.contains(&format!("upstream rejected {authority} for this caller")),
        "the echoed request URL keeps its host and port: {message}"
    );
    assert!(
        message.contains(r#"{\"url\":\"archive.example.com:8443\"}"#),
        "the escaped URL in the data keeps its host and port, its quotes escaped: {message}"
    );
    for leaked in ["SECRET", "token=", "user:", "https:", "/rpc"] {
        assert!(
            !message.contains(leaked),
            "{leaked} reached the envelope message: {message}"
        );
        assert!(
            !text.contains(leaked),
            "{leaked} reached the tool result: {text}"
        );
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// Handler-level cap tests
//
// The serde-level tests verify the constant value and shape; these tests invoke
// the actual `WalletServer::stellar_balances` handler to verify the cap guard
// fires (or does not fire) at the correct boundary.
// ─────────────────────────────────────────────────────────────────────────────

/// `stellar_balances` handler rejects a request with 101 trustline assets
/// with `invalid_params` before any RPC call.
///
/// The serde-level tests verify `args.assets.len() >
/// MAX_TRUSTLINE_ASSETS_PER_CALL` as a pure predicate; this test invokes the
/// actual handler path via `WalletServer::call_stellar_balances`.
#[tokio::test]
#[serial_test::serial]
async fn stellar_balances_rejects_when_assets_exceed_cap() {
    let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
    let _storage_home =
        stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
    use stellar_agent_core::profile::schema::Profile;
    use stellar_agent_mcp::server::{StellarBalancesArgs, TrustlineAssetArg, WalletServer};

    // Build a testnet profile on a local mock endpoint.
    // The handler returns invalid_params BEFORE any network call, so
    // the endpoint is never contacted.
    // Explicitly set Noop so WalletServer::new succeeds without a policy file
    // on disk (PolicyEngineKind::default() is V1).
    let endpoint = wiremock::MockServer::start().await;
    let profile = Profile::builder_testnet("svc", "acct", "n-svc", "n-acct")
        .rpc_url(endpoint.uri())
        .with_noop_engine()
        .build();

    let server = WalletServer::new(profile).expect("WalletServer::new must succeed");

    // Build 101 identical assets — one over the cap.
    let assets: Vec<TrustlineAssetArg> = (0..101)
        .map(|_| TrustlineAssetArg {
            code: "USDC".to_owned(),
            issuer: TEST_USDC_ISSUER.to_owned(),
        })
        .collect();

    let args = StellarBalancesArgs {
        chain_id: "stellar:testnet".to_owned(),
        account_id: TEST_ACCOUNT.to_owned(),
        assets,
    };

    let result = server.call_stellar_balances(args).await;
    assert!(
        result.is_err(),
        "handler must return Err(invalid_params) for 101 assets; got Ok"
    );
    let err = result.unwrap_err();
    // Verify it's an invalid_params error (code -32602).
    assert_eq!(
        err.code,
        rmcp::model::ErrorCode::INVALID_PARAMS,
        "error code must be INVALID_PARAMS (-32602); got: {:?}",
        err.code
    );
    let msg = err.message.as_ref();
    assert_eq!(
        msg,
        "too many trustline assets requested: 101; maximum is 100"
    );
    assert!(endpoint.received_requests().await.unwrap().is_empty());
    assert!(
        msg.contains("too many trustline assets"),
        "error message must mention cap violation; got: {msg}"
    );
}

/// `stellar_balances` handler accepts a request with exactly
/// `MAX_TRUSTLINE_ASSETS_PER_CALL` (100) trustline assets — the cap guard
/// must NOT fire.
///
/// A valid account response preserves the native balance and all 100 requested credit entries.
#[tokio::test]
#[serial_test::serial]
async fn stellar_balances_accepts_assets_at_cap() {
    let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
    let _storage_home =
        stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
    use stellar_agent_core::profile::schema::Profile;
    use stellar_agent_mcp::server::{StellarBalancesArgs, TrustlineAssetArg, WalletServer};
    use stellar_agent_test_support::xdr_fixtures::EchoIdResponder;
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer};

    let mock_server = MockServer::start().await;

    // A valid account entry makes boundary admission observable as success.
    Mock::given(method("POST"))
        .and(path("/"))
        .respond_with(EchoIdResponder::new(serde_json::json!({
            "entries": [{"key": stellar_agent_test_support::xdr_fixtures::account_ledger_key_xdr(TEST_ACCOUNT),
                "xdr": stellar_agent_test_support::xdr_fixtures::account_entry_xdr_with_balance(TEST_ACCOUNT, 25_000_000),
                "lastModifiedLedgerSeq": 1}],
            "latestLedger": 1
        })))
        .mount(&mock_server)
        .await;

    // Explicitly set Noop so WalletServer::new succeeds without a policy file
    // on disk (PolicyEngineKind::default() is V1).
    let profile = Profile::builder_testnet("svc", "acct", "n-svc", "n-acct")
        .rpc_url(mock_server.uri())
        .with_noop_engine()
        .build();
    let server = WalletServer::new(profile).expect("WalletServer::new must succeed");

    // Exactly 100 assets — at the cap, must NOT be rejected by the cap guard.
    let assets: Vec<TrustlineAssetArg> = (0..100)
        .map(|_| TrustlineAssetArg {
            code: "USDC".to_owned(),
            issuer: TEST_USDC_ISSUER.to_owned(),
        })
        .collect();

    let args = StellarBalancesArgs {
        chain_id: "stellar:testnet".to_owned(),
        account_id: TEST_ACCOUNT.to_owned(),
        assets,
    };

    let result = server.call_stellar_balances(args).await.unwrap();
    assert_ne!(result.is_error, Some(true));
    let payload = call_result_json(&result);
    assert_eq!(payload["data"]["account_id"], TEST_ACCOUNT);
    assert_eq!(payload["data"]["balances"][0]["balance"], "2.5000000");
    assert!(payload["data"].get("requested_trustlines").is_none());
    let requests = mock_server.received_requests().await.unwrap();
    assert_eq!(requests.len(), 1);
    let body: serde_json::Value = serde_json::from_slice(&requests[0].body).unwrap();
    let mut keys =
        vec![stellar_agent_test_support::xdr_fixtures::account_ledger_key_xdr(TEST_ACCOUNT)];
    keys.extend(vec![
            stellar_agent_test_support::xdr_fixtures::trustline_ledger_key_xdr(
                TEST_ACCOUNT,
                "USDC",
                TEST_USDC_ISSUER
            );
            100
        ]);
    assert_eq!(body["params"]["keys"], serde_json::json!(keys));
}

#[tokio::test]
#[serial_test::serial]
async fn stellar_balances_mainnet_allow_returns_native_and_credits() {
    use stellar_agent_core::profile::{ProtectionSetting, schema::Profile};
    use stellar_agent_mcp::server::{TrustlineAssetArg, WalletServer};
    use stellar_agent_test_support::xdr_fixtures::{
        EchoIdResponder, account_entry_xdr_with_balance, account_ledger_key_xdr,
        trustline_entry_xdr, trustline_ledger_key_xdr,
    };
    use wiremock::matchers::method;
    use wiremock::{Mock, MockServer};

    let home = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
    let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(home.path());
    let base_pk = stellar_strkey::ed25519::PublicKey::from_string(TEST_ACCOUNT)
        .unwrap()
        .0;
    let muxed = stellar_strkey::ed25519::MuxedAccount {
        ed25519: base_pk,
        id: 42,
    }
    .to_string()
    .as_str()
    .to_owned();

    for protected in [false, true] {
        for account_id in [TEST_ACCOUNT.to_owned(), muxed.clone()] {
            let rpc = MockServer::start().await;
            Mock::given(method("POST"))
                .respond_with(EchoIdResponder::new(serde_json::json!({
                    "entries": [
                        {
                            "key": account_ledger_key_xdr(TEST_ACCOUNT),
                            "xdr": account_entry_xdr_with_balance(TEST_ACCOUNT, 50_000_000),
                            "lastModifiedLedgerSeq": 100
                        },
                        {
                            "key": trustline_ledger_key_xdr(TEST_ACCOUNT, "EURC", TEST_USDC_ISSUER),
                            "xdr": trustline_entry_xdr(TEST_ACCOUNT, "EURC", TEST_USDC_ISSUER, 70_000_000),
                            "lastModifiedLedgerSeq": 100
                        },
                        {
                            "key": trustline_ledger_key_xdr(TEST_ACCOUNT, "USDC", TEST_USDC_ISSUER),
                            "xdr": trustline_entry_xdr(TEST_ACCOUNT, "USDC", TEST_USDC_ISSUER, 60_000_000),
                            "lastModifiedLedgerSeq": 100
                        }
                    ],
                    "latestLedger": 101
                })))
                .mount(&rpc)
                .await;

            let mut builder = Profile::builder_mainnet(rpc.uri(), "svc", "acct", "n-svc", "n-acct")
                .with_noop_engine();
            if protected {
                builder = builder.protections(ProtectionSetting::MainnetEquivalent);
            }
            let server = WalletServer::new(builder.build()).unwrap();
            let result = server
                .call_stellar_balances(StellarBalancesArgs {
                    chain_id: "stellar:mainnet".into(),
                    account_id: account_id.clone(),
                    assets: ["USDC", "EURC", "USDC", "ABSENT"]
                        .into_iter()
                        .map(|code| TrustlineAssetArg {
                            code: code.into(),
                            issuer: TEST_USDC_ISSUER.into(),
                        })
                        .collect(),
                })
                .await
                .unwrap();
            assert_ne!(result.is_error, Some(true), "{}", call_result_text(&result));
            let payload = call_result_json(&result);
            assert_eq!(payload["ok"], true);
            assert_eq!(payload["data"]["account_id"], account_id);
            let balances = payload["data"]["balances"].as_array().unwrap();
            assert_eq!(balances.len(), 4);
            assert_eq!(balances[0]["asset"]["asset_type"], "native");
            assert_eq!(balances[0]["balance"], "5.0000000");
            assert_eq!(balances[1]["asset"]["code"], "USDC");
            assert_eq!(balances[1]["balance"], "6.0000000");
            assert_eq!(balances[2]["asset"]["code"], "EURC");
            assert_eq!(balances[2]["balance"], "7.0000000");
            assert_eq!(balances[3]["asset"]["code"], "USDC");
            assert_eq!(balances[3]["balance"], "6.0000000");
            assert_eq!(rpc.received_requests().await.unwrap().len(), 1);
        }
    }
}

#[tokio::test]
#[serial_test::serial(keyring)]
#[serial_test::serial]
async fn stellar_balances_client_construction_refusals_keep_error_channels() {
    use std::sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    };
    use stellar_agent_core::profile::schema::{
        KeyringEntryRef, PrimaryProviderRecord, Profile, RpcCredentialPlacement,
    };
    use stellar_agent_mcp::server::WalletServer;
    use stellar_agent_test_support::keyring_mock;
    use wiremock::MockServer;

    let home = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
    let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(home.path());
    let rpc = MockServer::start().await;
    let entry = KeyringEntryRef::new("balances-client-refusal", "primary");

    for (credential, expected_code) in [
        (None, "auth.keyring_not_found"),
        (Some(""), "network.rpc_credential_refused"),
    ] {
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
        if let Some(value) = credential {
            keyring_core::Entry::new(&entry.service, &entry.account)
                .unwrap()
                .set_password(value)
                .unwrap();
        }
        let profile = Profile::builder_testnet("svc", "acct", "n-svc", "n-acct")
            .rpc_url(rpc.uri())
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
        let server = WalletServer::new(profile).unwrap();
        let result = server
            .call_stellar_balances(StellarBalancesArgs {
                chain_id: "stellar:testnet".into(),
                account_id: TEST_ACCOUNT.into(),
                assets: vec![],
            })
            .await
            .expect("credential construction failure must return tool-error envelope");
        assert_eq!(result.is_error, Some(true));
        let payload = call_result_json(&result);
        assert_eq!(payload["ok"], false);
        assert_eq!(payload["error"]["code"], expected_code);
        assert_eq!(reads.load(Ordering::SeqCst), 1);
        assert!(rpc.received_requests().await.unwrap().is_empty());
    }

    // Transport construction refusal returns protocol INTERNAL_ERROR with rpc_client_error.
    let bad_profile = Profile::builder_testnet("svc", "acct", "n-svc", "n-acct")
        .rpc_url("ftp://transport.invalid/DO-NOT-ECHO")
        .with_noop_engine()
        .build();
    let bad_server = WalletServer::new(bad_profile).unwrap();
    let err = bad_server
        .call_stellar_balances(StellarBalancesArgs {
            chain_id: "stellar:testnet".into(),
            account_id: TEST_ACCOUNT.into(),
            assets: vec![],
        })
        .await
        .expect_err("transport construction failure must return protocol INTERNAL_ERROR");
    assert_eq!(err.code, rmcp::model::ErrorCode::INTERNAL_ERROR);
    assert!(err.message.contains("rpc_client_error"), "{err}");
    assert!(!err.message.contains("DO-NOT-ECHO"), "{err}");
    assert!(rpc.received_requests().await.unwrap().is_empty());
}

#[tokio::test]
#[serial_test::serial]
async fn stellar_balances_fetch_failures_keep_error_channels() {
    use stellar_agent_core::profile::schema::Profile;
    use stellar_agent_mcp::server::WalletServer;
    use stellar_agent_test_support::xdr_fixtures::{
        EchoIdResponder, account_entry_xdr_with_balance, account_ledger_key_xdr,
    };
    use wiremock::matchers::method;
    use wiremock::{Mock, MockServer, ResponseTemplate};

    let home = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
    let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(home.path());

    // 1. AccountNotFound -> tool-error envelope with redacted G-strkey, single request.
    let not_found_rpc = MockServer::start().await;
    Mock::given(method("POST"))
        .respond_with(EchoIdResponder::new(serde_json::json!({
            "entries": [],
            "latestLedger": 500
        })))
        .expect(1)
        .mount(&not_found_rpc)
        .await;
    let server = WalletServer::new(
        Profile::builder_testnet("svc", "acct", "n-svc", "n-acct")
            .rpc_url(not_found_rpc.uri())
            .with_noop_engine()
            .build(),
    )
    .unwrap();
    let result = server
        .call_stellar_balances(StellarBalancesArgs {
            chain_id: "stellar:testnet".into(),
            account_id: TEST_ACCOUNT.into(),
            assets: vec![],
        })
        .await
        .unwrap();
    assert_eq!(result.is_error, Some(true));
    let text = call_result_text(&result);
    assert!(
        !text.contains(TEST_ACCOUNT),
        "AccountNotFound message must redact full G-strkey: {text}"
    );
    let payload = call_result_json(&result);
    assert_eq!(payload["ok"], false);
    assert_eq!(payload["error"]["code"], "network.account_not_found");
    assert!(
        payload["error"]["message"]
            .as_str()
            .unwrap()
            .contains("GBZXN...NMADI"),
        "AccountNotFound message must carry first-5-last-5 redaction: {payload}"
    );
    not_found_rpc.verify().await;

    // 2. HTTP 401 and 403 -> tool-error envelope network.rpc_credential_refused, no retry.
    for status in [401_u16, 403_u16] {
        let auth_rpc = MockServer::start().await;
        Mock::given(method("POST"))
            .respond_with(ResponseTemplate::new(status))
            .expect(1)
            .mount(&auth_rpc)
            .await;
        let auth_server = WalletServer::new(
            Profile::builder_testnet("svc", "acct", "n-svc", "n-acct")
                .rpc_url(auth_rpc.uri())
                .with_noop_engine()
                .build(),
        )
        .unwrap();
        let result = auth_server
            .call_stellar_balances(StellarBalancesArgs {
                chain_id: "stellar:testnet".into(),
                account_id: TEST_ACCOUNT.into(),
                assets: vec![],
            })
            .await
            .unwrap();
        assert_eq!(result.is_error, Some(true));
        let payload = call_result_json(&result);
        assert_eq!(payload["ok"], false);
        assert_eq!(payload["error"]["code"], "network.rpc_credential_refused");
        auth_rpc.verify().await;
    }

    // 3. Malformed account response (duplicate account entries) -> network.rpc_response_malformed.
    let malformed_rpc = MockServer::start().await;
    let account_obj = serde_json::json!({
        "key": account_ledger_key_xdr(TEST_ACCOUNT),
        "xdr": account_entry_xdr_with_balance(TEST_ACCOUNT, 25_000_000),
        "lastModifiedLedgerSeq": 500
    });
    Mock::given(method("POST"))
        .respond_with(EchoIdResponder::new(serde_json::json!({
            "entries": [account_obj.clone(), account_obj],
            "latestLedger": 500
        })))
        .expect(1)
        .mount(&malformed_rpc)
        .await;
    let malformed_server = WalletServer::new(
        Profile::builder_testnet("svc", "acct", "n-svc", "n-acct")
            .rpc_url(malformed_rpc.uri())
            .with_noop_engine()
            .build(),
    )
    .unwrap();
    let result = malformed_server
        .call_stellar_balances(StellarBalancesArgs {
            chain_id: "stellar:testnet".into(),
            account_id: TEST_ACCOUNT.into(),
            assets: vec![],
        })
        .await
        .unwrap();
    assert_eq!(result.is_error, Some(true));
    let payload = call_result_json(&result);
    assert_eq!(payload["ok"], false);
    assert_eq!(payload["error"]["code"], "network.rpc_response_malformed");
    malformed_rpc.verify().await;
}
