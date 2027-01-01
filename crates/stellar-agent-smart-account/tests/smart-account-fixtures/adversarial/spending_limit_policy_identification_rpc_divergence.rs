//! Adversarial fixture: spending-limit policy identification — RPC hash disagreement.
//!
//! Scenario: primary and secondary RPCs return different wasm hashes for the same
//! policy contract during `identify_spending_limit_policy`. Both hashes are
//! individually plausible allowlist candidates, but the two RPCs disagree on which
//! hash is current → `NetworkRpcDivergence`.
//!
//! This validates that the two-RPC agreement check in `identify_spending_limit_policy`
//! fires before the single-entry allowlist match — a compromised or lagging RPC
//! cannot silently substitute a policy contract identity.

use std::sync::Arc;

use sha2::{Digest as _, Sha256};
use stellar_agent_core::hex::wasm_hash_first8_hex;
use stellar_agent_core::observability::RedactedStrkey;
use stellar_agent_smart_account::error::SaError;
use uuid::Uuid;
use wiremock::{
    Mock, MockServer, ResponseTemplate,
    matchers::{body_partial_json, method, path},
};

use super::combined_rpc_responder::{CombinedRpcResponder, SequencedSimulate};
use super::rpc_mock_helpers::{
    KNOWN_SPENDING_LIMIT_WASM_HASH, SOURCE_G, UNKNOWN_WASM_HASH, build_context_rule_scval_xdr,
    build_simulate_response, manager_two_url, policy_sc_address, signer_set_n_of_n,
    tmp_audit_writer, zero_sc_address,
};

// ── Test ──────────────────────────────────────────────────────────────────────

/// Primary returns `KNOWN_SPENDING_LIMIT_WASM_HASH` for the policy; secondary
/// returns `UNKNOWN_WASM_HASH`.
///
/// The two-RPC agreement check in `identify_spending_limit_policy` detects the
/// hash disagreement and returns `NetworkRpcDivergence` before performing the
/// allowlist match.
#[tokio::test]
#[serial_test::serial]
async fn policy_hash_rpc_disagreement_returns_rpc_divergence() {
    let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
    let _storage_home =
        stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
    let (audit_writer, audit_log_path, _dir) = tmp_audit_writer();

    let policy = policy_sc_address();

    // Both primary and secondary receive the same ContextRule (one policy address).
    let cr_xdr =
        build_context_rule_scval_xdr(1, &signer_set_n_of_n(1), std::slice::from_ref(&policy));
    let sim_cr = build_simulate_response(&cr_xdr);

    // Primary: serves KNOWN_SPENDING_LIMIT_WASM_HASH for the policy contract instance.
    let primary_server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/"))
        .respond_with(CombinedRpcResponder::new(
            SOURCE_G,
            &policy,
            KNOWN_SPENDING_LIMIT_WASM_HASH,
            SequencedSimulate::new(vec![sim_cr.clone()]),
        ))
        .mount(&primary_server)
        .await;

    // Secondary: serves UNKNOWN_WASM_HASH for the policy contract instance.
    let secondary_server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/"))
        .respond_with(CombinedRpcResponder::new_unknown_hash(
            SOURCE_G,
            &policy,
            UNKNOWN_WASM_HASH,
            SequencedSimulate::new(vec![sim_cr.clone()]),
        ))
        .mount(&secondary_server)
        .await;

    let manager = manager_two_url(
        &primary_server.uri(),
        &secondary_server.uri(),
        Arc::clone(&audit_writer),
        audit_log_path,
    );

    let request_id = Uuid::new_v4().to_string();
    let result = manager
        .identify_spending_limit_policy(zero_sc_address(), 1, Some(SOURCE_G), request_id.clone())
        .await;

    assert!(
        matches!(
            result,
            Err(SaError::NetworkRpcDivergence {
                rule_id: Some(1),
                ..
            })
        ),
        "policy hash disagreement must return NetworkRpcDivergence; got: {result:?}"
    );
    let error = result.unwrap_err();
    assert_eq!(
        error.wire_code(),
        "network.rpc_divergence",
        "wire_code must be 'network.rpc_divergence'"
    );
    let SaError::NetworkRpcDivergence {
        smart_account_redacted,
        primary_view_digest_first8,
        secondary_view_digest_first8,
        request_id: reported_request_id,
        ..
    } = error
    else {
        unreachable!("matched above")
    };
    let view_digest = |hash: [u8; 32]| wasm_hash_first8_hex(&Sha256::digest(hash).into());
    assert_eq!(smart_account_redacted, "CAAAA...ABSC4");
    assert_eq!(
        primary_view_digest_first8,
        view_digest(KNOWN_SPENDING_LIMIT_WASM_HASH)
    );
    assert_eq!(secondary_view_digest_first8, view_digest(UNKNOWN_WASM_HASH));
    assert_eq!(reported_request_id, request_id);
}

/// A failed policy wasm-hash fetch refuses with `DeploymentFailed` naming the
/// endpoint; when both fetches fail, the primary failure is reported.
#[tokio::test]
#[serial_test::serial]
async fn policy_hash_fetch_failure_reports_the_primary_endpoint_first() {
    let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
    let _storage_home =
        stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
    let (audit_writer, audit_log_path, _dir) = tmp_audit_writer();

    let policy = policy_sc_address();
    let cr_xdr =
        build_context_rule_scval_xdr(1, &signer_set_n_of_n(1), std::slice::from_ref(&policy));
    let sim_cr = build_simulate_response(&cr_xdr);

    // Serves the context rule; `getLedgerEntries` fails when `ledger_fails`.
    let endpoint = |ledger_fails: bool| {
        let policy = policy.clone();
        let sim_cr = sim_cr.clone();
        async move {
            let server = MockServer::start().await;
            if ledger_fails {
                Mock::given(method("POST"))
                    .and(body_partial_json(
                        serde_json::json!({ "method": "getLedgerEntries" }),
                    ))
                    .respond_with(ResponseTemplate::new(500))
                    .mount(&server)
                    .await;
            }
            Mock::given(method("POST"))
                .and(path("/"))
                .respond_with(CombinedRpcResponder::new(
                    SOURCE_G,
                    &policy,
                    KNOWN_SPENDING_LIMIT_WASM_HASH,
                    SequencedSimulate::new(vec![sim_cr]),
                ))
                .mount(&server)
                .await;
            server
        }
    };

    for (primary_fails, secondary_fails, expected) in [
        (true, false, "primary RPC policy wasm-hash fetch failed: "),
        (false, true, "secondary RPC policy wasm-hash fetch failed: "),
        (true, true, "primary RPC policy wasm-hash fetch failed: "),
    ] {
        let primary_server = endpoint(primary_fails).await;
        let secondary_server = endpoint(secondary_fails).await;
        let manager = manager_two_url(
            &primary_server.uri(),
            &secondary_server.uri(),
            Arc::clone(&audit_writer),
            audit_log_path.clone(),
        );
        let result = manager
            .identify_spending_limit_policy(zero_sc_address(), 1, None, Uuid::new_v4().to_string())
            .await;
        assert!(
            matches!(
                &result,
                Err(SaError::DeploymentFailed {
                    phase,
                    redacted_reason,
                }) if *phase == "simulate" && redacted_reason.starts_with(expected)
            ),
            "primary fails {primary_fails}, secondary fails {secondary_fails}: \
             expected `{expected}`; got: {result:?}"
        );
    }
}

/// Type-level: `NetworkRpcDivergence` from spending-limit-policy identification
/// carries the same wire code as `NetworkRpcDivergence` from any other consumer.
#[test]
fn network_rpc_divergence_wire_code_is_consistent() {
    let policy_id_divergence = SaError::NetworkRpcDivergence {
        rule_id: Some(1),
        smart_account_redacted: RedactedStrkey::from_already_redacted("CAAAA...AD2KM"),
        primary_view_digest_first8: "aabb0011".to_owned(),
        secondary_view_digest_first8: "ccdd9922".to_owned(),
        request_id: Uuid::new_v4().to_string(),
    };
    assert_eq!(policy_id_divergence.wire_code(), "network.rpc_divergence");
}
