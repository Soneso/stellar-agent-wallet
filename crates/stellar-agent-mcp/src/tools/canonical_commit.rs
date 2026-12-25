//! The lookup of a canonical classic operation and the check of a toolset
//! candidate. The payment workflow of `stellar-agent-network` commits them.
//!
//! A canonical preparation stores the lasting intent under its business id.
//! The commit looks the id up, rebuilds the envelope from the stored intent
//! with a fresh sequence, deadline and oracle witness at the prepared
//! envelope's fee per operation, and signs under the authority of the stored
//! record: its approval record or a fresh policy decision. The deadline is
//! the earlier of 120 seconds after the rebuild and the last whole second
//! strictly before the authority's end, which for a successor is also
//! bounded by the record's execution end. A commit needs no process nonce and
//! can continue after a restart.

use rmcp::model::CallToolResult;
use stellar_agent_core::approval::ClassicIntent;
use stellar_agent_core::protected::verified_policy::VerifiedPolicy;
use stellar_agent_network::policy_state::{BusinessId, OperationHandle};

use crate::server::{ClassicWriteGuard, WalletServer};
use crate::tools::common::ledger_err_result;

/// A canonical operation a commit continues, with its validated stored intent.
#[derive(Debug)]
pub(super) struct CanonicalTarget {
    /// The business id the commit named, which the result echoes.
    pub(super) business_id: BusinessId,
    /// The operation the commit begins its next attempt for.
    pub(super) handle: OperationHandle,
    /// The stored intent the envelope is rebuilt from.
    pub(super) intent: ClassicIntent,
}

/// Checks the clipped toolset candidate before any lease or nonce use.
/// A contract payment is compared with the `retained` envelope of its record.
pub(super) fn check_toolset_candidate(
    envelope: &str,
    intent: &ClassicIntent,
    fee_cap: u32,
    policy: &VerifiedPolicy,
    retained: Option<&str>,
) -> Result<(), CallToolResult> {
    use stellar_agent_network::checked::canonical::{
        CanonicalCheck, CanonicalRefusal, match_envelope,
    };
    let now_ms =
        stellar_agent_network::clock::now_ms().map_err(|error| ledger_err_result(&error))?;
    match_envelope(
        envelope,
        &CanonicalCheck {
            intent,
            fee_cap_stroops: fee_cap,
            now_ms,
            claim_entry: None,
            policy,
            retained_envelope: retained,
        },
    )
    .map(|_| ())
    .map_err(|error| {
        let precondition = match error {
            CanonicalRefusal::ContractPayment(reason) => return ledger_err_result(&reason.into()),
            CanonicalRefusal::Deadline(reason) => reason,
            _ => stellar_agent_network::checked::CheckedPrecondition::IntentDivergence,
        };
        ledger_err_result(
            &stellar_agent_network::checked::CheckedAuthorizationError::Refused(precondition)
                .report("canonical_commit"),
        )
    })
}

impl WalletServer {
    /// The primary client, once its endpoint proved to serve the profile's
    /// network, and the canonical operation a commit under `business_id`
    /// continues: [`WalletServer::canonical_commit_target`] after the probe,
    /// as the envelope route looks its record up after the probe.
    ///
    /// # Errors
    ///
    /// The call's whole answer: the client and probe refusals, and the
    /// lookup's.
    pub(super) async fn canonical_entry(
        &self,
        guard: &ClassicWriteGuard<'_>,
        business_id: BusinessId,
        source: &str,
        kind: stellar_agent_network::policy_state::OperationKind,
        matches_compacted: impl FnOnce([u8; 32]) -> bool,
        matches: impl FnOnce(&ClassicIntent) -> bool,
    ) -> Result<
        (
            stellar_agent_network::StellarRpcClient,
            CanonicalTarget,
            tokio::time::Instant,
        ),
        Result<CallToolResult, rmcp::ErrorData>,
    > {
        let client = match self.write_primary_client() {
            Ok(client) => client,
            Err(error) => return Err(crate::tools::common::rpc_client_failure(&error)),
        };
        let deadline = stellar_agent_network::operational::readiness_deadline();
        if let Err(error) = self.probe_write_endpoint(&client, deadline).await {
            return Err(Ok(crate::tools::common::wallet_error_result(&error)));
        }
        let target = self
            .canonical_commit_target(
                guard.policy,
                business_id,
                source,
                kind,
                matches_compacted,
                matches,
            )
            .map_err(Ok)?;
        // Enforce primary operational readiness after replay lookup and before
        // any execution account or ancillary reads on this commit.
        if let Err(error) =
            stellar_agent_network::operational::operational_check(&client, deadline).await
        {
            return Err(Ok(crate::tools::common::wallet_error_result(&error)));
        }
        Ok((client, target, deadline))
    }
}

#[cfg(any(test, feature = "test-helpers"))]
pub(super) mod candidate_hook {
    use std::sync::{Mutex, PoisonError};
    type Edit = fn(&mut String);
    pub(in crate::tools) static NEXT: Mutex<Option<Edit>> = Mutex::new(None);

    pub(in crate::tools) fn applied(mut envelope: String) -> String {
        if let Some(edit) = NEXT.lock().unwrap_or_else(PoisonError::into_inner).take() {
            edit(&mut envelope);
        }
        envelope
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, reason = "test fixtures and assertions")]
    use super::*;
    use stellar_agent_network::fees::ClassicFeeChoice;
    const NOW: u64 = 1_000_999;

    fn candidate(max_time: u64) -> (ClassicIntent, String) {
        use stellar_agent_core::approval::{IntentAsset, IntentPayload, MemoFact};
        use stellar_agent_network::operation_entry::{
            IntentBaseFacts, classic_intent, intent_envelope,
        };
        let source = stellar_agent_test_support::signed_envelope::account_id_for_seed([1; 32]);
        let destination = stellar_agent_test_support::signed_envelope::account_id_for_seed([2; 32]);
        let intent = classic_intent(
            IntentBaseFacts {
                chain_id: "stellar:mainnet",
                source: &source,
                policy_digest: [3; 32],
                signed_fee_cap: Some(500),
                profile_fee_cap: None,
                fee_choice: ClassicFeeChoice::ProfileDefault,
                memo: MemoFact::None,
                contract_fee_cap: None,
            },
            IntentPayload::Pay {
                destination,
                asset: IntentAsset::Native,
                amount_stroops: 10,
            },
        )
        .unwrap();
        let envelope = intent_envelope(
            &intent,
            stellar_agent_core::profile::caip2::MAINNET_PASSPHRASE,
            1,
            100,
            max_time,
        )
        .unwrap();
        (intent, envelope)
    }

    fn checked(envelope: &str, intent: &ClassicIntent) -> Result<(), CallToolResult> {
        check_toolset_candidate(
            envelope,
            intent,
            500,
            &VerifiedPolicy::empty_for_test(),
            None,
        )
    }

    #[test]
    #[serial_test::serial(clock)]
    fn toolset_candidate_accepts_the_clipped_margin_plus_one_ms() {
        let _clock = stellar_agent_network::clock::set_now_ms_for_test(NOW);
        let maximum = stellar_agent_network::operation_entry::canonical_max_time_s(NOW, 1_031_001);
        let (intent, envelope) = candidate(maximum);
        assert_eq!(maximum * 1000 - NOW, 30_001);
        assert!(checked(&envelope, &intent).is_ok());
    }

    #[test]
    #[serial_test::serial(clock)]
    fn toolset_candidate_clock_failure_is_a_business_refusal() {
        let (intent, envelope) = candidate(1_120);
        let _clock = stellar_agent_network::clock::set_clock_error_for_test();
        let result = checked(&envelope, &intent).unwrap_err();
        assert_eq!(
            crate::tools::common::assert_business_envelope(&result).0,
            "wallet.clock_error"
        );
    }

    #[test]
    #[serial_test::serial(clock)]
    fn toolset_candidate_deadline_refusal_logs_the_precondition() {
        let _clock = stellar_agent_network::clock::set_now_ms_for_test(NOW + 1);
        let capture = stellar_agent_test_support::CaptureWriter::new();
        let subscriber = tracing_subscriber::fmt()
            .with_max_level(tracing::Level::DEBUG)
            .with_ansi(false)
            .with_writer(capture.clone())
            .finish();
        let _subscriber = tracing::subscriber::set_default(subscriber);
        tracing::callsite::rebuild_interest_cache();
        let (intent, envelope) = candidate(1_031);
        let result = checked(&envelope, &intent).unwrap_err();
        assert_eq!(
            crate::tools::common::assert_business_envelope(&result).0,
            "network.protected_authorization_refused"
        );
        let log = capture.captured_str();
        assert!(log.contains("deadline_within_margin"), "{log}");
        assert!(log.contains("canonical_commit"), "{log}");
    }

    #[test]
    #[serial_test::serial(clock)]
    fn toolset_candidate_mismatch_is_divergence() {
        use stellar_xdr::{
            Limits, Memo, MuxedAccount, OperationBody, ReadXdr, TransactionEnvelope, Uint256,
            WriteXdr,
        };
        let _clock = stellar_agent_network::clock::set_now_ms_for_test(NOW);
        let (intent, envelope) = candidate(1_120);
        assert!(checked(&envelope, &intent).is_ok());
        for field in ["fee", "source", "amount", "destination", "memo"] {
            let mut changed =
                TransactionEnvelope::from_xdr_base64(&envelope, Limits::none()).unwrap();
            if let TransactionEnvelope::Tx(tx) = &mut changed {
                match field {
                    "fee" => tx.tx.fee = 501,
                    "source" => tx.tx.source_account = MuxedAccount::Ed25519(Uint256([9; 32])),
                    "memo" => tx.tx.memo = Memo::Id(42),
                    _ => {
                        let mut operations = tx.tx.operations.to_vec();
                        if let OperationBody::Payment(pay) = &mut operations[0].body {
                            if field == "amount" {
                                pay.amount += 1;
                            } else {
                                pay.destination = MuxedAccount::Ed25519(Uint256([9; 32]));
                            }
                        }
                        tx.tx.operations = operations.try_into().unwrap();
                    }
                }
            }
            let changed = changed.to_xdr_base64(Limits::none()).unwrap();
            let result = checked(&changed, &intent).unwrap_err();
            assert_eq!(
                crate::tools::common::assert_business_envelope(&result).0,
                "simulation.divergence",
                "{field}"
            );
        }
    }
}
