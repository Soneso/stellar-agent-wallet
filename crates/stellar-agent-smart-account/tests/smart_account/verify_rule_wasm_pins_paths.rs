//! Mock-driven path tests for `ContextRuleManager::verify_rule_wasm_pins`.
//!
//! All tests hold the serial lock because the RPC client's proxy cache and
//! HTTP-proxy environment variables are process-global state. Each audit
//! writer comes from `isolated_audit_writer`, so every test also holds its own
//! marked `STELLAR_AGENT_HOME`.

use std::sync::Arc;
use std::time::Duration;

use serial_test::serial;

use stellar_agent_core::audit_log::AuditEntry;
use stellar_agent_core::audit_log::schema::WasmHashPin;
use stellar_agent_core::constants::SIMULATE_SENTINEL_G;
use stellar_agent_core::observability::redact_strkey_first5_last5;

use stellar_agent_core::audit_log::test_helpers::testnet_rule_account;
use stellar_agent_smart_account::error::SaError;
use stellar_agent_smart_account::managers::rules::{
    ContextRuleManager, ContextRuleManagerConfig, PinStatus, parse_c_strkey_to_smart_account,
};
use stellar_agent_smart_account::managers::signers::build_external_signer_scval;
use stellar_agent_test_support::xdr_fixtures::contract_instance_ledger_entries_json;
use stellar_xdr::{
    AccountId, LedgerKey, Limits, MuxedAccount, PublicKey, ReadXdr, ScMap, ScMapEntry, ScSymbol,
    ScVal, ScVec, TransactionEnvelope, Uint256, WriteXdr,
};
use wiremock::{
    Mock, MockServer, Request, Respond, ResponseTemplate,
    matchers::{method, path},
};

use crate::rpc_mock_helpers;

use rpc_mock_helpers::{
    IsolatedAuditDir, SorobanRpcDispatcher, account_entry_xdr, build_context_rule_scval_xdr,
    build_ledger_entries_account, build_ledger_entries_empty, build_simulate_response,
    isolated_audit_writer, manager_one_url, manager_two_url, policy_sc_address, signer_set_n_of_n,
    zero_sc_address,
};

const ACCOUNT: &str = "CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAD2KM";
const NETWORK_PASSPHRASE: &str = "Test SDF Network ; September 2015";
const CHAIN_ID: &str = "stellar:testnet";

/// An account distinct from the sentinel, named as an explicit source.
const EXPLICIT_SOURCE_G: &str = "GBBD47IF6LWK7P7MDEVSCWR7DPUWV3NY3DTQEVFL4NAT4AQH3ZLLFLA5";

/// A manager over a primary and a secondary server that each answer
/// `get_context_rule` with rule `rule_id` attached to `policies`. Each server
/// holds the account [`EXPLICIT_SOURCE_G`] at its sequence number in
/// `sequences`, or no account for `None`. The returned servers, the primary
/// first, record every request they receive.
#[allow(
    clippy::expect_used,
    reason = "test helper asserts fixture construction invariants"
)]
async fn manager_with_rule(
    rule_id: u32,
    policies: Vec<stellar_xdr::ScAddress>,
    sequences: [Option<i64>; 2],
) -> (ContextRuleManager, [MockServer; 2], IsolatedAuditDir) {
    let (audit_writer, audit_log_path, tmp_dir) = isolated_audit_writer();
    let signers = signer_set_n_of_n(0);
    let rule_xdr = build_context_rule_scval_xdr(rule_id, &signers, &policies);

    let servers = [MockServer::start().await, MockServer::start().await];
    for (server, sequence) in servers.iter().zip(sequences) {
        let mut accounts = build_ledger_entries_empty();
        if let Some(sequence) = sequence {
            accounts = build_ledger_entries_account(EXPLICIT_SOURCE_G);
            accounts["entries"][0]["xdr"] = account_entry_xdr(EXPLICIT_SOURCE_G, sequence).into();
        }
        Mock::given(method("POST"))
            .and(path("/"))
            .respond_with(SorobanRpcDispatcher::new(
                accounts,
                build_simulate_response(&rule_xdr),
            ))
            .mount(server)
            .await;
    }

    let signers_manager = Arc::new(manager_two_url(
        &servers[0].uri(),
        &servers[1].uri(),
        Arc::clone(&audit_writer),
        audit_log_path,
    ));

    let manager = ContextRuleManager::new(
        ContextRuleManagerConfig::new(
            servers[0].uri(),
            NETWORK_PASSPHRASE.to_owned(),
            Duration::from_secs(5),
            CHAIN_ID.to_owned(),
        )
        .with_intent_admission(
            stellar_agent_smart_account::signing::intent_test_helpers::shared_no_value_admission(),
        )
        .with_signers_manager(signers_manager)
        .with_audit_writer(audit_writer),
    )
    .expect("ContextRuleManager::new must succeed");
    // The caller keeps `tmp_dir` in scope for the test's lifetime, and its
    // drop restores `STELLAR_AGENT_HOME` and removes both directories.
    (manager, servers, tmp_dir)
}

/// The account keys a recorded RPC exchange looked up and the simulations it
/// ran.
struct RecordedRpc {
    /// The account of each `LedgerKey::Account` in a `getLedgerEntries`
    /// request, as raw ed25519 bytes.
    account_lookups: Vec<[u8; 32]>,
    /// The source account bytes and sequence number of each
    /// `simulateTransaction` envelope.
    simulations: Vec<([u8; 32], i64)>,
}

/// Decodes every request `server` recorded.
#[allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    reason = "test helper decodes recorded fixture requests"
)]
async fn recorded_rpc(server: &MockServer) -> RecordedRpc {
    let mut recorded = RecordedRpc {
        account_lookups: Vec::new(),
        simulations: Vec::new(),
    };
    for request in server
        .received_requests()
        .await
        .expect("the mock server records requests")
    {
        let body: serde_json::Value = serde_json::from_slice(&request.body).unwrap();
        match body["method"].as_str().unwrap() {
            "getLedgerEntries" => {
                for key in body["params"]["keys"].as_array().unwrap() {
                    let key =
                        LedgerKey::from_xdr_base64(key.as_str().unwrap(), Limits::none()).unwrap();
                    if let LedgerKey::Account(account) = key {
                        let AccountId(PublicKey::PublicKeyTypeEd25519(Uint256(bytes))) =
                            account.account_id;
                        recorded.account_lookups.push(bytes);
                    }
                }
            }
            "simulateTransaction" => {
                let envelope = TransactionEnvelope::from_xdr_base64(
                    body["params"]["transaction"].as_str().unwrap(),
                    Limits::none(),
                )
                .unwrap();
                let TransactionEnvelope::Tx(envelope) = envelope else {
                    panic!("a simulation envelope is a version 1 transaction")
                };
                let MuxedAccount::Ed25519(Uint256(source)) = envelope.tx.source_account else {
                    panic!("a simulation source is an ed25519 account")
                };
                recorded.simulations.push((source, envelope.tx.seq_num.0));
            }
            other => panic!("unexpected RPC method: {other}"),
        }
    }
    recorded
}

/// The raw ed25519 bytes of a G-strkey.
#[allow(clippy::expect_used, reason = "test constants are valid strkeys")]
fn account_bytes(g: &str) -> [u8; 32] {
    stellar_strkey::ed25519::PublicKey::from_string(g)
        .expect("a valid G-strkey")
        .0
}

/// Each endpoint reads the rule once. With no source, each read simulates from
/// the sentinel with sequence number 1 (the sentinel's sequence `0` plus one)
/// and looks up no account. An explicit source is looked up once on each
/// endpoint, and each read simulates from that account at the sequence number
/// its own endpoint reports plus one. The rule holds no contract and has no pin
/// record, which reports `no_pin`.
#[tokio::test]
#[serial]
#[allow(clippy::expect_used, reason = "test asserts successful fixture path")]
async fn verify_rule_wasm_pins_returns_no_pin_without_contracts_and_without_audit_pin() {
    assert!(stellar_agent_test_support::keyring_mock::install().is_ok());
    let rule_id = 31;
    for source in [None, Some(EXPLICIT_SOURCE_G)] {
        let (manager, servers, _tmp_dir) =
            manager_with_rule(rule_id, vec![], [Some(100), Some(200)]).await;

        let result = manager
            .verify_rule_wasm_pins(zero_sc_address(), rule_id, source, "req-no-record")
            .await
            .expect("verify_rule_wasm_pins must return a result");

        assert_eq!(result.verifier_pin_status, PinStatus::NoPin);
        assert_eq!(result.policy_pin_status, PinStatus::NoPin);
        assert!(result.pinned_verifier_hashes.is_empty());
        assert!(result.pinned_policy_hashes.is_empty());

        for (server, next_sequence) in servers.iter().zip([101, 201]) {
            let recorded = recorded_rpc(server).await;
            let (lookups, simulation) = match source {
                None => (vec![], (account_bytes(SIMULATE_SENTINEL_G), 1)),
                Some(g) => (vec![account_bytes(g)], (account_bytes(g), next_sequence)),
            };
            assert_eq!(recorded.account_lookups, lookups, "source={source:?}");
            assert_eq!(recorded.simulations, vec![simulation], "source={source:?}");
        }
    }
}

/// An explicit source the secondary does not hold refuses with the failed
/// account lookup, and the secondary simulates nothing.
#[tokio::test]
#[serial]
#[allow(clippy::panic, reason = "test asserts the refusal")]
async fn verify_rule_wasm_pins_refuses_a_source_missing_on_the_secondary() {
    assert!(stellar_agent_test_support::keyring_mock::install().is_ok());
    let rule_id = 31;
    let (manager, [primary, secondary], _tmp_dir) =
        manager_with_rule(rule_id, vec![], [Some(100), None]).await;

    let result = manager
        .verify_rule_wasm_pins(
            zero_sc_address(),
            rule_id,
            Some(EXPLICIT_SOURCE_G),
            "req-secondary-account",
        )
        .await;

    let Err(SaError::AuthEntryConstructionFailed {
        stage,
        redacted_reason,
    }) = &result
    else {
        panic!("expected AuthEntryConstructionFailed; got {result:?}");
    };
    assert_eq!(*stage, "auth_payload");
    assert_eq!(
        redacted_reason,
        &format!(
            "source-account fetch failed: account '{EXPLICIT_SOURCE_G}' was not found on the network"
        )
    );
    let source = account_bytes(EXPLICIT_SOURCE_G);
    let primary = recorded_rpc(&primary).await;
    assert_eq!(primary.account_lookups, vec![source]);
    assert_eq!(primary.simulations, vec![(source, 101)]);
    let secondary = recorded_rpc(&secondary).await;
    assert_eq!(secondary.account_lookups, vec![source]);
    assert!(secondary.simulations.is_empty());
}

#[tokio::test]
#[serial]
#[allow(clippy::expect_used, reason = "test asserts successful fixture path")]
async fn verify_rule_wasm_pins_returns_no_pin_when_contracts_exist_without_audit_pin() {
    assert!(stellar_agent_test_support::keyring_mock::install().is_ok());
    let rule_id = 32;
    let (manager, _servers, _tmp_dir) =
        manager_with_rule(rule_id, vec![policy_sc_address()], [None, None]).await;

    let result = manager
        .verify_rule_wasm_pins(zero_sc_address(), rule_id, None, "req-no-pin")
        .await
        .expect("verify_rule_wasm_pins must return a result");

    assert_eq!(result.verifier_pin_status, PinStatus::NoPin);
    assert_eq!(result.policy_pin_status, PinStatus::NoPin);
    assert!(result.pinned_verifier_hashes.is_empty());
    assert!(result.pinned_policy_hashes.is_empty());
}

struct MixedPinsResponder {
    rule: ScVal,
    available: serde_json::Value,
    unavailable_key: LedgerKey,
}

#[allow(
    clippy::unwrap_used,
    clippy::panic,
    reason = "test fixture construction and assertions"
)]
impl Respond for MixedPinsResponder {
    fn respond(&self, request: &Request) -> ResponseTemplate {
        let body: serde_json::Value = serde_json::from_slice(&request.body).unwrap();
        let mut response = serde_json::json!({"jsonrpc": "2.0", "id": body["id"]});
        match body["method"].as_str().unwrap() {
            "simulateTransaction" => {
                response["result"] = serde_json::json!({
                    "results": [{"auth": [], "xdr": self.rule.to_xdr_base64(Limits::none()).unwrap()}],
                    "latestLedger": 1000,
                });
            }
            "getLedgerEntries" => {
                let keys = body["params"]["keys"].as_array().unwrap();
                assert_eq!(keys.len(), 1);
                let key =
                    LedgerKey::from_xdr_base64(keys[0].as_str().unwrap(), Limits::none()).unwrap();
                if key == self.unavailable_key {
                    response["error"] =
                        serde_json::json!({"code": -32603, "message": "pin probe unavailable"});
                } else {
                    assert_eq!(keys[0], self.available["entries"][0]["key"]);
                    response["result"] = self.available.clone();
                }
            }
            other => panic!("unexpected RPC method: {other}"),
        }
        ResponseTemplate::new(200).set_body_json(response)
    }
}

/// A drifted pin remains drift beside an unavailable pin, in either kind.
/// The report carries the unavailable probe's wire code; the unavailable kind's observed list is empty.
#[tokio::test]
#[serial]
#[allow(
    clippy::unwrap_used,
    reason = "test fixture construction and assertions"
)]
async fn verify_pins_mixed_drift_and_unavailable_preserves_both_statuses_and_code() {
    assert!(stellar_agent_test_support::keyring_mock::install().is_ok());
    let verifier = stellar_strkey::Contract([0x41; 32]).to_string();
    let policy = stellar_strkey::Contract([0x42; 32]).to_string();
    let vector = |items: Vec<ScVal>| ScVal::Vec(Some(ScVec(items.try_into().unwrap())));
    let field = |key: &str, val| ScMapEntry {
        key: ScVal::Symbol(ScSymbol(key.try_into().unwrap())),
        val,
    };
    let rule = ScVal::Map(Some(ScMap(
        vec![
            field("id", ScVal::U32(7)),
            field(
                "policies",
                vector(vec![ScVal::Address(
                    parse_c_strkey_to_smart_account(&policy).unwrap(),
                )]),
            ),
            field("policy_ids", vector(vec![ScVal::U32(0)])),
            field("signer_ids", vector(vec![ScVal::U32(0)])),
            field(
                "signers",
                vector(vec![
                    build_external_signer_scval(
                        parse_c_strkey_to_smart_account(&verifier).unwrap(),
                        &[0x11; 32],
                    )
                    .unwrap(),
                ]),
            ),
        ]
        .try_into()
        .unwrap(),
    )));

    for verifier_drifts in [true, false] {
        let (audit, audit_log_path, _tmp_dir) = isolated_audit_writer();
        audit
            .lock()
            .unwrap()
            .write_entry(AuditEntry::new_sa_context_rule_created_v2(
                &testnet_rule_account(ACCOUNT),
                7,
                "default",
                1,
                1,
                None,
                "pins",
                vec![WasmHashPin::new([0x11; 32])],
                vec![WasmHashPin::new([0x22; 32])],
                false,
                false,
                vec![],
                vec![],
            ))
            .unwrap();
        let (available, unavailable) = if verifier_drifts {
            (&verifier, &policy)
        } else {
            (&policy, &verifier)
        };
        let available: serde_json::Value = serde_json::from_str(
            &contract_instance_ledger_entries_json(available, [0xab; 32]),
        )
        .unwrap();
        let unavailable: serde_json::Value = serde_json::from_str(
            &contract_instance_ledger_entries_json(unavailable, [0xcd; 32]),
        )
        .unwrap();
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .respond_with(MixedPinsResponder {
                rule: rule.clone(),
                available: available["result"].clone(),
                unavailable_key: LedgerKey::from_xdr_base64(
                    unavailable["result"]["entries"][0]["key"].as_str().unwrap(),
                    Limits::none(),
                )
                .unwrap(),
            })
            .mount(&server)
            .await;
        let signers = Arc::new(manager_one_url(
            &server.uri(),
            Arc::clone(&audit),
            audit_log_path,
        ));
        let manager = ContextRuleManager::new(
            ContextRuleManagerConfig::new(
                server.uri(),
                NETWORK_PASSPHRASE.to_owned(),
                Duration::from_secs(5),
                CHAIN_ID.to_owned(),
            )
            .with_intent_admission(stellar_agent_smart_account::signing::intent_test_helpers::shared_no_value_admission())
            .with_signers_manager(signers)
            .with_audit_writer(audit),
        )
        .unwrap();
        let result = manager
            .verify_rule_wasm_pins(
                parse_c_strkey_to_smart_account(ACCOUNT).unwrap(),
                7,
                None,
                "mixed-pins",
            )
            .await
            .unwrap();
        let (verifier_status, policy_status) = if verifier_drifts {
            (PinStatus::Drift, PinStatus::Unavailable)
        } else {
            (PinStatus::Unavailable, PinStatus::Drift)
        };
        assert_eq!(result.smart_account, ACCOUNT);
        assert_eq!(result.rule_id, 7);
        assert_eq!(
            result.verifier_pin_status, verifier_status,
            "verifier_drifts={verifier_drifts}"
        );
        assert_eq!(
            result.policy_pin_status, policy_status,
            "verifier_drifts={verifier_drifts}"
        );
        assert_eq!(result.unavailable_wire_code, Some("sa.deployment_failed"));
        assert_eq!(
            result.pinned_verifier_hashes,
            [WasmHashPin::new([0x11; 32])]
        );
        assert_eq!(result.pinned_policy_hashes, [WasmHashPin::new([0x22; 32])]);
        let (drifted, unavailable) = if verifier_drifts {
            (
                &result.observed_verifier_hashes,
                &result.observed_policy_hashes,
            )
        } else {
            (
                &result.observed_policy_hashes,
                &result.observed_verifier_hashes,
            )
        };
        assert_eq!(drifted, &[Some(WasmHashPin::new([0xab; 32]))]);
        assert!(unavailable.is_empty());
        let report = serde_json::to_value(&result).unwrap();
        assert_eq!(
            report["verifier_pin_status"],
            if verifier_drifts {
                "drift"
            } else {
                "unavailable"
            }
        );
        assert_eq!(
            report["policy_pin_status"],
            if verifier_drifts {
                "unavailable"
            } else {
                "drift"
            }
        );
        assert_eq!(report["unavailable_wire_code"], "sa.deployment_failed");
    }
}

/// Runs `verify_rule_wasm_pins` for rule 7, whose only signer is an
/// `External` signer on a verifier serving `live`, after writing `created`.
#[allow(clippy::unwrap_used, reason = "test fixture construction")]
async fn single_verifier_report(
    created: AuditEntry,
    live: [u8; 32],
    request_id: &str,
) -> stellar_agent_smart_account::managers::rules::VerifyPinsResult {
    let verifier = stellar_strkey::Contract([0x41; 32]).to_string();
    let vector = |items: Vec<ScVal>| ScVal::Vec(Some(ScVec(items.try_into().unwrap())));
    let field = |key: &str, val| ScMapEntry {
        key: ScVal::Symbol(key.try_into().unwrap()),
        val,
    };
    let rule = ScVal::Map(Some(ScMap(
        vec![
            field("id", ScVal::U32(7)),
            field("policies", vector(vec![])),
            field("policy_ids", vector(vec![])),
            field("signer_ids", vector(vec![ScVal::U32(0)])),
            field(
                "signers",
                vector(vec![
                    build_external_signer_scval(
                        parse_c_strkey_to_smart_account(&verifier).unwrap(),
                        &[0x11; 32],
                    )
                    .unwrap(),
                ]),
            ),
        ]
        .try_into()
        .unwrap(),
    )));
    let (audit, audit_log_path, _dir) = isolated_audit_writer();
    audit.lock().unwrap().write_entry(created).unwrap();
    let available: serde_json::Value =
        serde_json::from_str(&contract_instance_ledger_entries_json(&verifier, live)).unwrap();
    let unavailable: serde_json::Value =
        serde_json::from_str(&contract_instance_ledger_entries_json(
            &stellar_strkey::Contract([0x42; 32]).to_string(),
            [0xcd; 32],
        ))
        .unwrap();
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .respond_with(MixedPinsResponder {
            rule,
            available: available["result"].clone(),
            unavailable_key: LedgerKey::from_xdr_base64(
                unavailable["result"]["entries"][0]["key"].as_str().unwrap(),
                Limits::none(),
            )
            .unwrap(),
        })
        .mount(&server)
        .await;
    let signers = Arc::new(manager_one_url(
        &server.uri(),
        Arc::clone(&audit),
        audit_log_path,
    ));
    let manager = ContextRuleManager::new(
        ContextRuleManagerConfig::new(
            server.uri(),
            NETWORK_PASSPHRASE.to_owned(),
            Duration::from_secs(5),
            CHAIN_ID.to_owned(),
        )
        .with_intent_admission(
            stellar_agent_smart_account::signing::intent_test_helpers::shared_no_value_admission(),
        )
        .with_signers_manager(signers)
        .with_audit_writer(audit),
    )
    .unwrap();
    manager
        .verify_rule_wasm_pins(
            parse_c_strkey_to_smart_account(ACCOUNT).unwrap(),
            7,
            None,
            request_id,
        )
        .await
        .unwrap()
}

/// A rule-created row pinning `verifier_hashes` for rule 7.
fn created_v2(verifier_hashes: Vec<WasmHashPin>, request_id: &str) -> AuditEntry {
    AuditEntry::new_sa_context_rule_created_v2(
        &testnet_rule_account(ACCOUNT),
        7,
        "default",
        1,
        0,
        None,
        request_id,
        verifier_hashes,
        vec![],
        false,
        false,
        vec![],
        vec![],
    )
}

#[cfg(feature = "test-helpers")]
#[tokio::test]
#[serial]
async fn verify_pins_reports_a_revoked_pinned_verifier_as_matching() {
    let report = single_verifier_report(
        created_v2(vec![WasmHashPin::new([0xee; 32])], "revoked-report"),
        [0xee; 32],
        "revoked-report",
    )
    .await;
    assert_eq!(report.verifier_pin_status, PinStatus::Match);
}

/// A live verifier whose hash shares the pinned hash's first eight bytes
/// reports drift, and the report's full hashes tell the two apart.
#[cfg(feature = "test-helpers")]
#[tokio::test]
#[serial]
#[allow(clippy::expect_used, reason = "test fixture assertions")]
async fn verify_pins_reports_an_equal_prefix_twin_as_drift_with_both_full_hashes() {
    let pinned = [0x42u8; 32];
    let mut twin = pinned;
    twin[8..].fill(0x43);
    let report = single_verifier_report(
        created_v2(vec![WasmHashPin::new(pinned)], "twin-report"),
        twin,
        "twin-report",
    )
    .await;
    assert_eq!(report.verifier_pin_status, PinStatus::Drift);
    assert_eq!(report.pinned_verifier_hashes, [WasmHashPin::new(pinned)]);
    assert_eq!(
        report.observed_verifier_hashes,
        [Some(WasmHashPin::new(twin))]
    );
    let json = serde_json::to_value(&report).expect("report serializes");
    assert_eq!(json["pinned_verifier_hashes"][0], hex::encode(pinned));
    assert_eq!(json["observed_verifier_hashes"][0], hex::encode(twin));
    assert!(json.get("pinned_verifier_first8").is_none(), "{json}");
    assert!(json.get("observed_verifier_first8").is_none(), "{json}");
}

/// A pin record of eight-byte prefixes reports both halves `unavailable`
/// with `sa.wasm_pin_incomplete`, empty hash lists, and no drift row.
#[cfg(feature = "test-helpers")]
#[tokio::test]
#[serial]
async fn verify_pins_reports_an_incomplete_pin_record_as_unavailable() {
    let created = AuditEntry::new_sa_context_rule_created(
        redact_strkey_first5_last5(ACCOUNT),
        7,
        "default",
        1,
        0,
        None,
        CHAIN_ID,
        "incomplete-report",
        vec!["4242424242424242".to_owned()],
        vec![],
        true,
        true,
        vec![],
        vec![],
    );
    let report = single_verifier_report(created, [0x42; 32], "incomplete-report").await;
    assert_eq!(report.verifier_pin_status, PinStatus::Unavailable);
    assert_eq!(report.policy_pin_status, PinStatus::Unavailable);
    assert_eq!(report.unavailable_wire_code, Some("sa.wasm_pin_incomplete"));
    assert!(report.pinned_verifier_hashes.is_empty());
    assert!(report.observed_verifier_hashes.is_empty());
    assert!(!report.mutable_override && !report.unknown_override);
}
