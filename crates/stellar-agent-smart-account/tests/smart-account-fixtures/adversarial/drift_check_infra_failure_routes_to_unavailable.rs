//! Adversarial fixture: drift-check infrastructure failure routes to unavailable.
//!
//! The signing path must not report `WasmHashDrift` unless a concrete
//! verifier/policy drift row was emitted. The passkey path reads the rule's
//! state row, then runs the pinned-hash drift check, then compares the
//! signer set. This fixture makes the drift check's policy executable read
//! diverge between the two endpoints, after the state row was read and
//! before the signer-set comparison, which never runs.
//!
//! # Invariant
//!
//! When the policy drift re-fetch hits a cross-RPC divergence error, the signing
//! path must route to `DriftCheckUnavailable` rather than reporting `WasmHashDrift`,
//! because no concrete drift row was emitted. When both endpoints agree on an
//! executable the pin does not hold, the path reports `WasmHashDrift` and the
//! assertion row carries `failure:policy_hash_drift`.

#![cfg(feature = "test-helpers")]

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use stellar_agent_core::audit_log::entry::AuditEntry;
use stellar_agent_core::audit_log::schema::{EventKind, WasmHashPin};
use stellar_agent_core::audit_log::test_helpers::verified_audit_entries;
use stellar_agent_core::constants::SIMULATE_SENTINEL_G;
use stellar_agent_core::observability::redact_strkey_first5_last5;
use stellar_agent_core::profile::caip2::TESTNET_PASSPHRASE;
use stellar_agent_core::smart_account::rule_id::ContextRuleId;
use stellar_agent_smart_account::managers::auth_entry::PartialSorobanAuthorizationEntry;
use stellar_agent_smart_account::managers::auth_entry::test_helpers::partial_authorization_entry;
use stellar_agent_smart_account::managers::credentials::{
    CredentialsError, CredentialsManager, SignWithPasskeyOutcome,
};
use stellar_xdr::{ContractId, Hash, LedgerKey, Limits, ReadXdr, ScAddress};
use wiremock::{
    Mock, MockServer, Request, Respond, ResponseTemplate,
    matchers::{method, path},
};

use super::combined_rpc_responder::SequencedSimulate;
use super::rpc_mock_helpers::{
    KNOWN_WASM_HASH, UNKNOWN_WASM_HASH, build_context_rule_scval_xdr, build_ledger_entries_account,
    build_ledger_entries_contract_instance, build_simulate_response, policy_sc_address,
    signer_set_n_of_n, tmp_audit_writer, write_baseline,
};

const RULE_ID: u32 = 1;

/// A valid testnet auth entry for the zero smart account over [`RULE_ID`].
fn testnet_entry() -> PartialSorobanAuthorizationEntry {
    partial_authorization_entry(
        ScAddress::Contract(ContractId(Hash([0u8; 32]))),
        TESTNET_PASSPHRASE,
        vec![ContextRuleId::new(RULE_ID)],
    )
    .expect("fixture auth entry builds")
}

struct SequencedLedgerResponder {
    source_g: &'static str,
    policy_hashes: Vec<[u8; 32]>,
    ledger_call: AtomicUsize,
    simulate: SequencedSimulate,
}

impl SequencedLedgerResponder {
    fn new(policy_hashes: Vec<[u8; 32]>, simulate: Vec<serde_json::Value>) -> Self {
        Self {
            source_g: SIMULATE_SENTINEL_G,
            policy_hashes,
            ledger_call: AtomicUsize::new(0),
            simulate: SequencedSimulate::new(simulate),
        }
    }
}

impl Respond for SequencedLedgerResponder {
    fn respond(&self, request: &Request) -> ResponseTemplate {
        let body: serde_json::Value =
            serde_json::from_slice(&request.body).unwrap_or(serde_json::json!({}));
        let req_id = body.get("id").cloned().unwrap_or(serde_json::json!(1));
        let method_name = body
            .get("method")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("");

        let result = match method_name {
            "simulateTransaction" => self.simulate.next(),
            "getLedgerEntries" => {
                let key = body
                    .get("params")
                    .and_then(|p| p.get("keys"))
                    .and_then(|k| k.as_array())
                    .and_then(|arr| arr.first())
                    .and_then(|k| k.as_str())
                    .unwrap_or("");
                if LedgerKey::from_xdr_base64(key, Limits::none())
                    .map(|k| matches!(k, LedgerKey::Account(_)))
                    .unwrap_or(false)
                {
                    build_ledger_entries_account(self.source_g)
                } else {
                    let idx = self.ledger_call.fetch_add(1, Ordering::Relaxed);
                    assert!(
                        idx < self.policy_hashes.len(),
                        "fixture out of range: policy hash index {idx} >= {}",
                        self.policy_hashes.len()
                    );
                    build_ledger_entries_contract_instance(
                        &policy_sc_address(),
                        self.policy_hashes[idx],
                    )
                }
            }
            _ => serde_json::json!({}),
        };

        ResponseTemplate::new(200)
            .set_body_json(serde_json::json!({
                "jsonrpc": "2.0",
                "id": req_id,
                "result": result
            }))
            .insert_header("content-type", "application/json")
    }
}

/// Signs over a rule whose one policy is pinned at [`KNOWN_WASM_HASH`] while
/// the primary and the secondary endpoint report `primary_hash` and
/// `secondary_hash` as its executable; returns the result and the audit rows.
async fn sign_with_live_policy(
    primary_hash: [u8; 32],
    secondary_hash: [u8; 32],
) -> (
    Result<SignWithPasskeyOutcome, CredentialsError>,
    Vec<AuditEntry>,
) {
    stellar_agent_test_support::keyring_mock::install().unwrap();
    let (audit_writer, audit_log_path, dir) = tmp_audit_writer();
    let smart_account_strkey = format!("{}", stellar_strkey::Contract([0u8; 32]));
    let smart_account_redacted = redact_strkey_first5_last5(&smart_account_strkey);
    let policy = policy_sc_address();
    let signer_set = signer_set_n_of_n(1);
    // Lock-ordering verification: seed the baseline before constructing the
    // signers manager and before the signing path can acquire the shared writer,
    // keeping this fixture out of the runtime drift-check lock sequence.
    write_baseline(&audit_writer, RULE_ID, &smart_account_redacted, &signer_set);

    let pinned_policy = WasmHashPin::new(KNOWN_WASM_HASH);
    {
        let entry = AuditEntry::new_sa_context_rule_created_v2(
            &smart_account_redacted,
            RULE_ID,
            "default",
            1,
            1,
            None,
            "stellar:testnet",
            uuid::Uuid::new_v4().to_string(),
            vec![],
            vec![pinned_policy],
            false,
            false,
            vec![],
            vec![],
        );
        audit_writer
            .lock()
            .expect("audit writer poisoned")
            .write_entry(entry)
            .expect("context-rule-created row must write");
    }

    let context_rule_xdr =
        build_context_rule_scval_xdr(RULE_ID, &signer_set, std::slice::from_ref(&policy));
    let context_rule_response = build_simulate_response(&context_rule_xdr);

    // The drift check reads the rule from the primary, then the policy's
    // instance from each endpoint. The comparison's reads would follow; a
    // refusal ends the check first. A ledger read past the first per endpoint
    // fails the responder's range assertion.
    let primary = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/"))
        .respond_with(SequencedLedgerResponder::new(
            vec![primary_hash],
            vec![context_rule_response.clone()],
        ))
        .mount(&primary)
        .await;

    let secondary = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/"))
        .respond_with(SequencedLedgerResponder::new(
            vec![secondary_hash],
            vec![context_rule_response],
        ))
        .mount(&secondary)
        .await;

    let signers_manager = Arc::new(super::rpc_mock_helpers::manager_two_url(
        &primary.uri(),
        &secondary.uri(),
        Arc::clone(&audit_writer),
        audit_log_path,
    ));
    let manager =
        CredentialsManager::new(dir.path().join("passkeys"), "default", "localhost", None);

    let result = manager
        .sign_with_passkey_rule(
            &stellar_agent_smart_account::signing::intent_test_helpers::gate(vec![]),
            "missing-before-show",
            &testnet_entry(),
            signers_manager,
            "127.0.0.1:0".parse().expect("socket addr parses"),
            Duration::from_millis(10),
            |_| {},
            true, // accept_single_verifier: bypass diversification (fixture tests drift infra)
        )
        .await;
    (result, verified_audit_entries(&audit_writer))
}

#[tokio::test]
#[serial_test::serial]
async fn policy_rpc_divergence_routes_to_drift_check_unavailable() {
    // The endpoints disagree on the policy's executable.
    let (result, entries) = sign_with_live_policy(KNOWN_WASM_HASH, UNKNOWN_WASM_HASH).await;

    match &result {
        Err(CredentialsError::DriftCheckUnavailable { source }) => assert!(
            matches!(
                source.as_ref(),
                stellar_agent_smart_account::error::SaError::NetworkRpcDivergence { .. }
            ),
            "the drift check's policy read diverged: {source:?}"
        ),
        other => {
            panic!("non-drift inner SaError must route to DriftCheckUnavailable; got {other:?}")
        }
    }

    assert!(
        !entries.iter().any(|entry| matches!(
            entry.event_kind,
            EventKind::SaVerifierHashDrift { .. } | EventKind::SaPolicyHashDrift { .. }
        )),
        "infrastructure failure must not emit verifier/policy drift rows"
    );
    assert!(
        entries.iter().any(|entry| matches!(
            &entry.event_kind,
            EventKind::PasskeyAssertion { result, .. } if result == "failure:drift_check_unavailable"
        )),
        "PasskeyAssertion(failure:drift_check_unavailable) row must be emitted"
    );
}

#[tokio::test]
#[serial_test::serial]
async fn policy_drift_records_the_policy_drift_tag() {
    // Both endpoints agree on an executable the pin does not hold.
    let (result, entries) = sign_with_live_policy(UNKNOWN_WASM_HASH, UNKNOWN_WASM_HASH).await;
    assert!(
        matches!(&result, Err(CredentialsError::WasmHashDrift { source })
        if matches!(source.as_ref(), stellar_agent_smart_account::SaError::PolicyHashDrift { rule_id: RULE_ID, .. })),
        "{result:?}"
    );
    let tags: Vec<&str> = entries
        .iter()
        .filter_map(|entry| match &entry.event_kind {
            EventKind::PasskeyAssertion { result, .. } => Some(result.as_str()),
            _ => None,
        })
        .collect();
    assert_eq!(tags, ["failure:policy_hash_drift"]);
}
