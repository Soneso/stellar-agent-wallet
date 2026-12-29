//! Offline integration tests for the network crate.

#[path = "network/account_client_coverage.rs"]
mod account_client_coverage;
#[path = "network/accounts_create_integration.rs"]
mod accounts_create_integration;
#[path = "network/audit_acquisition_discipline.rs"]
mod audit_acquisition_discipline;
#[path = "network/balances_integration.rs"]
mod balances_integration;
#[path = "network/balances_live.rs"]
mod balances_live;
#[path = "network/connection_counter_control.rs"]
mod connection_counter_control;
#[path = "network/endpoint_identity.rs"]
mod endpoint_identity;
#[path = "network/fee_stats_integration.rs"]
mod fee_stats_integration;
#[path = "network/fees_unit_integration.rs"]
mod fees_unit_integration;
#[path = "network/fetch_data_entry_regression.rs"]
mod fetch_data_entry_regression;
#[path = "network/friendbot_integration.rs"]
mod friendbot_integration;
#[path = "network/headless_keyring_dispatch.rs"]
mod headless_keyring_dispatch;
#[path = "network/health_within_deadline.rs"]
mod health_within_deadline;
#[path = "network/idempotent_submit_block_b_integration.rs"]
mod idempotent_submit_block_b_integration;
#[path = "network/idempotent_submit_integration.rs"]
mod idempotent_submit_integration;
#[path = "network/idempotent_submit_receipt_reconcile.rs"]
mod idempotent_submit_receipt_reconcile;
#[path = "network/keyring_extended_integration.rs"]
mod keyring_extended_integration;
#[path = "network/keyring_integration.rs"]
mod keyring_integration;
#[path = "network/pay_integration.rs"]
mod pay_integration;
#[path = "network/pay_live.rs"]
mod pay_live;
#[path = "network/payload_fixtures.rs"]
mod payload_fixtures;
#[path = "network/policy_engine.rs"]
mod policy_engine;
#[path = "network/pre_send_budget.rs"]
mod pre_send_budget;
#[path = "network/pre_send_guards.rs"]
mod pre_send_guards;
#[path = "network/redaction_audit.rs"]
mod redaction_audit;
#[path = "network/retention_poll_deadline.rs"]
mod retention_poll_deadline;
#[path = "network/retry_backoff_integration.rs"]
mod retry_backoff_integration;
#[path = "network/rpc_credential_placement.rs"]
mod rpc_credential_placement;
#[path = "network/rpc_error_text_redaction.rs"]
mod rpc_error_text_redaction;
#[path = "network/sep29_cross_rpc_integration.rs"]
mod sep29_cross_rpc_integration;
#[path = "network/sign_with_ledger_no_keyring_lookup.rs"]
mod sign_with_ledger_no_keyring_lookup;
#[path = "network/submission_record_integration.rs"]
mod submission_record_integration;
#[path = "network/submission_recorder_discipline.rs"]
mod submission_recorder_discipline;
#[path = "network/submit_binding_integration.rs"]
mod submit_binding_integration;
#[path = "network/submit_integration.rs"]
mod submit_integration;
#[path = "network/submit_result_mapping.rs"]
mod submit_result_mapping;
#[path = "network/submit_send_by.rs"]
mod submit_send_by;
#[path = "network/transaction_status_reads.rs"]
mod transaction_status_reads;
#[path = "network/window_admission.rs"]
mod window_admission;
#[path = "network/window_reconcile.rs"]
mod window_reconcile;

fn assert_sent(
    error: &stellar_agent_core::WalletError,
    envelope_xdr: &str,
    failed_tx_hash: Option<&str>,
) {
    assert_eq!(
        error.signed_request(),
        Some(&stellar_agent_core::error::SignedRequest {
            ledger: None,
            tx_hash: failed_tx_hash.map(str::to_owned),
            envelope_hash: Some(stellar_agent_test_support::signed_envelope::envelope_hash(
                envelope_xdr
            )),
        })
    );
}

/// Asserts that a sent transaction ended with an unknown outcome, under the
/// hash the caller can look up.
#[allow(
    clippy::panic,
    reason = "test helper; another error shape fails the test"
)]
fn assert_outcome_unknown(
    error: &stellar_agent_core::WalletError,
    envelope: &stellar_agent_test_support::signed_envelope::SignedTestEnvelope,
) {
    use stellar_agent_core::error::{SubmissionError, WalletError};

    assert_sent(error, envelope.envelope_xdr(), None);
    let WalletError::Submission(SubmissionError::TxTimeout { tx_hash, .. }) = error.inner() else {
        panic!("expected TxTimeout, got {error:?}");
    };
    assert_eq!(tx_hash, envelope.tx_hash_hex());
}

/// A recorder that accepts every send and keeps every outcome it receives.
#[derive(Default)]
struct OutcomeLog {
    outcomes: std::sync::Mutex<Vec<stellar_agent_network::submission_record::SubmissionOutcome>>,
}

#[allow(
    clippy::unwrap_used,
    clippy::panic,
    reason = "test helper; a poisoned lock or another outcome fails the test"
)]
impl OutcomeLog {
    /// The diagnostic of the only outcome, which must be a lost answer.
    fn lost_answer(&self) -> String {
        use stellar_agent_network::submission_record::SubmissionOutcome;

        let outcomes = self.outcomes.lock().unwrap();
        let [SubmissionOutcome::TransportAfterSend { error }] = outcomes.as_slice() else {
            panic!("expected one lost answer, got {outcomes:?}");
        };
        error.clone()
    }
}

#[allow(
    clippy::unwrap_used,
    reason = "test helper; a poisoned lock fails the test"
)]
#[async_trait::async_trait]
impl stellar_agent_network::submission_record::SubmissionRecorder for OutcomeLog {
    async fn pre_send(
        &self,
        _intent: &stellar_agent_network::submission_record::SubmissionIntent,
    ) -> Result<(), stellar_agent_core::WalletError> {
        Ok(())
    }

    async fn outcome(
        &self,
        _intent: &stellar_agent_network::submission_record::SubmissionIntent,
        outcome: &stellar_agent_network::submission_record::SubmissionOutcome,
    ) {
        self.outcomes.lock().unwrap().push(outcome.clone());
    }
}

/// Mounts the two reads every submit performs before it sends: the endpoint
/// identity probe and the signer-set fetch for the envelope's source accounts.
pub(crate) async fn mount_probe_and_signers(
    server: &wiremock::MockServer,
    envelope: &stellar_agent_test_support::signed_envelope::SignedTestEnvelope,
) {
    use serde_json::json;
    use stellar_agent_core::profile::caip2::TESTNET_PASSPHRASE;
    use stellar_agent_test_support::EchoIdResponder;
    use stellar_agent_test_support::signed_envelope::get_network_result;
    use wiremock::Mock;
    use wiremock::matchers::{body_partial_json, method, path};

    Mock::given(method("POST"))
        .and(path("/"))
        .and(body_partial_json(json!({"method": "getNetwork"})))
        .respond_with(EchoIdResponder::new(get_network_result(TESTNET_PASSPHRASE)))
        .mount(server)
        .await;

    Mock::given(method("POST"))
        .and(path("/"))
        .and(body_partial_json(json!({"method": "getLedgerEntries"})))
        .respond_with(EchoIdResponder::new(envelope.ledger_entries_result()))
        .mount(server)
        .await;
}
