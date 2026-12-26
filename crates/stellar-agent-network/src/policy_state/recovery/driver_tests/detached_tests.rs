//! Recovery of authenticated claims without a receipt, and the surface that
//! each recovery audit row names.

use super::super::tests::{build_classic_pair, ok_tx_json, result_text};
use super::*;
use crate::policy_state::operations::tests::request;
use crate::policy_state::operations::{
    AttemptAuthorization, AttemptEnvelope, AttemptRequest, DetachedRecovery, IntentSlot,
    OperationHandle, OperationStatus,
};
use crate::policy_state::store::commit_faults::{COMMIT_FAULT_AFTER_COUNTER, observe_commit};
use crate::policy_state::{DomainBinding, OperationId};
use crate::submission_flow::{StatusRequest, reconcile_pass_committed, transaction_status};

/// The expiry bound of the claimed envelope, in seconds.
const MAX_TIME: u64 = NOW / 1_000 + 60;
/// The sequence of the claimed envelope.
const SEQUENCE: i64 = 101;
/// The latest ledger both endpoints report.
const TIP: u32 = 60;

/// A claimed authorization whose signed envelope no receipt or exposure
/// names yet, so recovery treats it as a detached subject.
struct Claimed {
    fx: Fx,
    operation: Option<OperationHandle>,
    writer: Arc<Mutex<AuditWriter>>,
    tx_hash: [u8; 32],
    signed_xdr: String,
}

impl Claimed {
    /// A claim without an operation.
    fn unlinked() -> Self {
        Self::new(false)
    }

    /// The claim of an operation in `Sending`.
    fn sending() -> Self {
        Self::new(true)
    }

    fn new(linked: bool) -> Self {
        let (source, unsigned_xdr, unsigned_sha, _, tx_hash, signed_xdr) =
            build_classic_pair([0x41; 32], SEQUENCE, MAX_TIME, 100);
        let mut fx = Fx::new();
        let binding = DomainBinding::Transaction {
            unsigned_envelope_sha256: unsigned_sha,
            tx_hash,
            source,
            sequence: SEQUENCE,
            max_time: Some(MAX_TIME),
        };
        let mut operation = None;
        if linked {
            let slot = IntentSlot::Envelope {
                unsigned_envelope_sha256: unsigned_sha,
                intent_digest: unsigned_sha,
                max_time: MAX_TIME,
            };
            let mut open = request("order-1", slot);
            open.envelope_xdr = Some(unsigned_xdr.clone());
            let handle = fx.open_new(&open);
            let mint = fx.operation_mint_request(&handle, binding, fx.policy(), vec![]);
            let started = fx
                .recorder()
                .begin_attempt(
                    &handle,
                    &AttemptRequest {
                        envelope: Some(AttemptEnvelope {
                            xdr: unsigned_xdr,
                            unsigned_envelope_sha256: unsigned_sha,
                        }),
                        authorization: AttemptAuthorization::Mint(Box::new(mint.clone())),
                        send_by_ms: MAX_TIME * 1_000,
                    },
                )
                .unwrap();
            fx.claim(&mint, started.minted.as_ref().unwrap());
            operation = Some(handle);
        } else {
            let mint = fx.mint_request(binding, fx.policy(), vec![]);
            let minted = fx.store.mint_authorization(&fx.profile, &mint).unwrap();
            fx.claim(&mint, &minted);
        }
        let writer = crate::submission_flow::recovery::tests::writer_at(&fx.profile.audit_log_path);
        Self {
            fx,
            operation,
            writer,
            tx_hash,
            signed_xdr,
        }
    }

    /// A primary and an oracle whose latest ledgers closed at `closes`
    /// seconds and that both answer the hash with `answer`.
    async fn pair(&self, closes: [u64; 2], answer: &Value) -> [MockServer; 2] {
        let pair = [
            endpoint(TIP, closes[0]).await,
            endpoint(TIP, closes[1]).await,
        ];
        for server in &pair {
            mount(server, "getTransaction", answer.clone()).await;
        }
        pair
    }

    /// The answer that includes the signed envelope before its bound.
    fn inclusion(&self) -> Value {
        ok_tx_json(
            &self.tx_hash,
            &self.signed_xdr,
            &result_text(true, 100),
            TIP - 2,
            MAX_TIME - 5,
            true,
        )
    }

    async fn recover(
        &self,
        pair: &[MockServer; 2],
        paired: bool,
        committed: &mut CommittedBatch,
    ) -> Result<RecoveryReport, RecoveryError> {
        let primary = StellarRpcClient::new(&pair[0].uri()).unwrap();
        let oracle = StellarRpcClient::new(&pair[1].uri()).unwrap();
        recover_outcomes_committed(
            &self.fx.store,
            &self.fx.profile,
            EndpointPair::from_clients(&primary, paired.then_some(&oracle)),
            &self.writer,
            Some(&self.tx_hash),
            false,
            RecoverySurface::CliStatus,
            committed,
        )
        .await
    }

    /// The subject as the store holds it, after its context validation.
    fn stored(&self) -> DetachedRecovery {
        let (_, mut subjects) = OperationStatus::new(&self.fx.store, &self.fx.profile)
            .detached_snapshot(Some(&self.tx_hash))
            .unwrap();
        assert_eq!(subjects.len(), 1);
        subjects.remove(0)
    }

    /// The stop of the stored run, read the way the next recovery reads it.
    fn stored_stop(&self) -> RecoveryStop {
        let subject = self.stored();
        let snapshot = RecoveryRunSnapshot::for_subject(
            subject.run.as_ref(),
            &subject.recovery_binding().unwrap(),
            MAX_TIME,
            &subject.source,
            false,
        )
        .unwrap();
        snapshot
            .record()
            .expect("the stored run is usable")
            .stop
            .clone()
            .unwrap()
    }
}

/// The reason, action and missing request of `result`.
fn needed(result: &RecoveryResult) -> (RecoveryReason, RecoveryAction, Option<RecoveryFailure>) {
    let RecoveryResult::NeedsEvidence {
        reason,
        missing,
        next_action,
    } = result
    else {
        panic!("evidence is missing: {result:?}");
    };
    (*reason, *next_action, *missing)
}

/// Without an oracle a detached subject reports what an attempt reports: the
/// configuration is missing, and no automatic retry can repair it.
#[tokio::test]
#[serial(clock)]
#[serial]
async fn a_detached_subject_without_an_oracle_requires_configuration() {
    let home = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
    let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(home.path());
    let fx = Fixture::new(1, NOW / 1_000 - 10);
    let pair = fx.pair([TIP, TIP], NOW, 0).await;
    let primary = StellarRpcClient::new(&pair[0].uri()).unwrap();
    let report = recover_outcomes(
        &fx.fx.store,
        &fx.fx.profile,
        EndpointPair::from_clients(&primary, None),
        &fx.writer,
        None,
    )
    .await
    .unwrap();
    let attempt = &report.attempts[0];
    let (reason, action, _) = needed(&attempt.result);

    let claim = Claimed::unlinked();
    let now = MAX_TIME + 6;
    claim.fx.clock.set(now * 1_000);
    let pair = claim.pair([now, now], &absence(TIP, now * 1_000)).await;
    let report = claim
        .recover(&pair, false, &mut CommittedBatch::default())
        .await
        .unwrap();
    let subject = report.subject.expect("the subject is reported");
    let (subject_reason, subject_action, _) = needed(&subject.result);
    assert_eq!(subject_reason, RecoveryReason::ConfigurationRequired);
    assert_eq!((subject_reason, subject_action), (reason, action));
    assert_eq!(subject.class, Some(RecoveryClass::Explicit));
    assert_eq!(subject.class, attempt.view.class);
    assert_eq!(subject.earliest_retry_ms, attempt.view.earliest_retry_ms);
}

/// Two endpoints that date one ledger differently disagree, whether or not
/// both close times lie past the expiry bound. The stored stop names the
/// ledger stage and its target, so the next recovery can read it.
#[tokio::test]
#[serial(clock)]
#[serial]
async fn a_detached_close_time_mismatch_is_a_disagreement() {
    let home = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
    let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(home.path());
    for (label, primary, behind) in [
        ("both past the bound, 1 s", MAX_TIME + 40, 1),
        ("both past the bound, 25 s", MAX_TIME + 40, 25),
        ("the oracle at the bound, 1 s", MAX_TIME + 1, 1),
        ("the oracle before the bound, 25 s", MAX_TIME + 10, 25),
    ] {
        let claim = Claimed::unlinked();
        let now = primary.max(MAX_TIME + 6);
        claim.fx.clock.set(now * 1_000);
        let pair = claim
            .pair([primary, primary - behind], &absence(TIP, primary * 1_000))
            .await;
        let report = claim
            .recover(&pair, true, &mut CommittedBatch::default())
            .await
            .unwrap();
        let subject = report.subject.expect("the subject is reported");
        let (reason, action, missing) = needed(&subject.result);
        assert_eq!(
            (reason, action, missing.map(|failure| failure.method)),
            (
                RecoveryReason::Disagreement,
                RecoveryAction::Wait,
                Some(RecoveryMethod::GetLedgers)
            ),
            "{label}"
        );
        assert!(!subject.sequence_released, "{label}");
        let stop = claim.stored_stop();
        assert_eq!(
            (stop.reason, stop.stage, stop.target),
            (
                RecoveryStopReason::Disagreement,
                RecoveryStage::Target,
                Some(TIP)
            ),
            "{label}"
        );
    }
}

/// A subject whose sequence is released but whose outcome stays unknown
/// needs the account's history, and its stored run stays usable.
#[tokio::test]
#[serial(clock)]
#[serial]
async fn a_detached_coverage_stop_is_readable() {
    let home = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
    let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(home.path());
    let claim = Claimed::unlinked();
    let now = MAX_TIME + 20;
    claim.fx.clock.set(now * 1_000);
    let pair = claim.pair([now, now], &absence(TIP, now * 1_000)).await;
    let report = claim
        .recover(&pair, true, &mut CommittedBatch::default())
        .await
        .unwrap();
    let subject = report.subject.expect("the subject is reported");
    assert!(subject.sequence_released);
    assert_eq!(needed(&subject.result).0, RecoveryReason::CoverageRequired);
    let stop = claim.stored_stop();
    assert_eq!(
        (stop.reason, stop.stage, stop.target),
        (
            RecoveryStopReason::CoverageRequired,
            RecoveryStage::Account,
            Some(TIP)
        )
    );
}

/// Restores the reader's version limit when a test ends.
struct ReaderLimit;
impl Drop for ReaderLimit {
    fn drop(&mut self) {
        crate::policy_state::store::READER_VERSION_CAP.set(None);
    }
}

/// The transitions that detached recovery commits reach the caller, also
/// when the report read after them refuses.
#[tokio::test]
#[serial(clock)]
#[serial]
async fn detached_transitions_reach_the_caller() {
    let home = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
    let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(home.path());
    for refuse_report in [false, true] {
        let claim = Claimed::sending();
        let id: OperationId = claim.operation.as_ref().unwrap().id();
        let now = MAX_TIME + 6;
        claim.fx.clock.set(now * 1_000);
        let pair = claim.pair([now, now], &claim.inclusion()).await;
        let _limit = ReaderLimit;
        // The first commit stores the running lease, the second the decision.
        let mut commits = 0;
        let _observed = observe_commit(move |point| {
            if point == COMMIT_FAULT_AFTER_COUNTER {
                commits += 1;
                if refuse_report && commits == 2 {
                    crate::policy_state::store::READER_VERSION_CAP.set(Some(1));
                }
            }
        });
        let mut committed = CommittedBatch::default();
        let result = claim.recover(&pair, true, &mut committed).await;
        assert_eq!(result.is_err(), refuse_report, "{result:?}");
        assert_eq!(
            committed
                .into_iter()
                .map(|edge| (edge.operation_id(), edge.state()))
                .collect::<Vec<_>>(),
            [
                (id, OperationState::SentOutcomeUnknown),
                (id, OperationState::Succeeded)
            ],
            "a later refusal: {refuse_report}"
        );
    }
}

/// The tool each checked recovery row of the profile's audit log names.
fn recovery_tools(fx: &Fx) -> Vec<String> {
    std::fs::read_to_string(&fx.profile.audit_log_path)
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str::<Value>(line).unwrap())
        .filter(|row| {
            row["decision_reason"]
                .as_str()
                .is_some_and(|reason| reason.starts_with("checked recovery subject"))
        })
        .map(|row| row["tool"].as_str().unwrap().to_owned())
        .collect()
}

/// Runs `surface`'s own entry over `pair`: one dispatch pass, or the status
/// lookup of `tx_hash`.
async fn enter(
    surface: RecoverySurface,
    fx: &Fx,
    writer: &Arc<Mutex<AuditWriter>>,
    tx_hash: &[u8; 32],
    pair: &[MockServer; 2],
    home: &std::path::Path,
) {
    let primary = StellarRpcClient::new(&pair[0].uri()).unwrap();
    let oracle = StellarRpcClient::new(&pair[1].uri()).unwrap();
    if surface == RecoverySurface::Dispatch {
        reconcile_pass_committed(
            &fx.profile,
            &fx.store,
            &primary,
            Some(&oracle),
            None,
            crate::clock::now_ms().unwrap(),
            || Ok(Arc::clone(writer)),
            &mut CommittedBatch::default(),
        )
        .await;
        return;
    }
    transaction_status(
        StatusRequest {
            profile: &fx.profile,
            profile_name: "ops",
            tx_hash: &stellar_agent_core::hex::encode(tx_hash),
            window: &fx.store,
            client: &primary,
            oracle: Some(&oracle),
            retry_recovery: false,
            surface,
        },
        || Ok(home.join("approvals")),
        || Ok(Arc::clone(writer)),
    )
    .await
    .unwrap();
}

/// A checked recovery row names the surface that ran the recovery, for a
/// detached subject and for a cancelled attempt.
#[tokio::test]
#[serial(clock)]
#[serial]
async fn a_recovery_row_names_its_surface() {
    let home = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
    let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(home.path());
    for (surface, tool) in [
        (RecoverySurface::CliStatus, "tx status"),
        (RecoverySurface::McpStatus, "stellar_transaction_status"),
    ] {
        let claim = Claimed::unlinked();
        let now = MAX_TIME + 6;
        claim.fx.clock.set(now * 1_000);
        let pair = claim.pair([now, now], &claim.inclusion()).await;
        enter(
            surface,
            &claim.fx,
            &claim.writer,
            &claim.tx_hash,
            &pair,
            home.path(),
        )
        .await;
        assert_eq!(recovery_tools(&claim.fx), [tool], "a detached subject");
    }
    for (surface, tool) in [
        (RecoverySurface::Dispatch, "reconcile_dispatch"),
        (RecoverySurface::CliStatus, "tx status"),
        (RecoverySurface::McpStatus, "stellar_transaction_status"),
    ] {
        let fx = Fixture::new(1, NOW / 1_000 - 10);
        fx.close(0, OperationState::Cancelled);
        let pair = fx.pair([TIP, TIP], NOW, 0).await;
        enter(
            surface,
            &fx.fx,
            &fx.writer,
            &[1 ^ 0x80; 32],
            &pair,
            home.path(),
        )
        .await;
        assert_eq!(recovery_tools(&fx.fx), [tool], "a cancelled attempt");
    }
}
