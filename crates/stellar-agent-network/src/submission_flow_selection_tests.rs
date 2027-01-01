// The shared security selection of status, dispatch scheduling and direct
// reconciliation, over library-produced testnet records. Included into
// `submission_flow::tests`, so every test here runs in both builds.

use stellar_agent_core::policy::v1::criteria::state_store::{StateKey, WindowEntry, WindowLimit};
use stellar_agent_core::profile::ProtectionSetting;

use crate::policy_state::operations::tests::Fx;
use crate::policy_state::{
    AttemptAuthorization, AttemptEnvelope, AttemptRequest, BusinessId, ChainScope, ClearForm,
    DomainBinding, ExposureIdentity, IntentSlot, OpenRequest, OperationId, OperationKind,
    OperationResult, OperationState, OperationTool, RecoveryAction, RecoveryResult,
    TransitionEvidence,
};

/// The fixture clock of [`Fx`].
const SELECTION_T0: u64 = 1_800_000_000_000;

/// The source account of every seeded submission.
const SELECTION_SOURCE: &str = "GAQAA5L65LSYH7CQ3VTJ7F3HHLGCL3DSLAR2Y47263D56MNNGHSQSTVY";

/// A data root for receipt stores and profile files, for the test's lifetime.
fn selection_home() -> (
    stellar_agent_test_support::StellarAgentHomeGuard,
    stellar_agent_test_support::sandbox::StateSandbox,
) {
    let home = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
    (
        stellar_agent_test_support::StellarAgentHomeGuard::new(home.path()),
        home,
    )
}

/// The testnet profile `name` with its audit log in `dir`.
fn selection_profile(name: &str, protected: bool, dir: &std::path::Path) -> Profile {
    let mut profile = Profile::builder_testnet_named(
        name,
        &format!("stellar-agent-signer-{name}"),
        "acct",
        "n-svc",
        "n-acct",
    )
    .protections(if protected {
        ProtectionSetting::MainnetEquivalent
    } else {
        ProtectionSetting::Standard
    })
    .build();
    profile.audit_log_path = dir.join("audit.jsonl");
    profile
}

/// An operation-store fixture on the testnet profile `name`.
fn testnet_fx(name: &str, protected: bool) -> Fx {
    stellar_agent_test_support::keyring_mock::install().unwrap();
    let dir = tempfile::TempDir::new().unwrap();
    let profile = selection_profile(name, protected, dir.path());
    Fx::with_profile(dir, profile, None)
}

/// Switches the fixture's in-memory profile setting, as an operator disables
/// or re-enables protections; the window, its keys and stored provenance stay.
fn switch(fx: &mut Fx, name: &str, protected: bool) {
    let dir = fx.profile.audit_log_path.parent().unwrap().to_owned();
    let window_key = fx.profile.policy_window_state_key_id.clone();
    fx.profile = selection_profile(name, protected, &dir);
    fx.profile.policy_window_state_key_id = window_key;
}

/// One exposed attempt: its operation, transaction hash and envelope hash.
#[derive(Debug, Clone)]
struct Exposed {
    operation: OperationId,
    tx_hash: [u8; 32],
    envelope: String,
}

impl Exposed {
    fn hash_hex(&self) -> String {
        stellar_agent_core::hex::encode(&self.tx_hash)
    }
}

/// Opens `business_id` under the fixture's current profile and runs its
/// first attempt through the library producers to the requested exposed state:
/// a minted and claimed authorization, then the classic exposure of
/// transaction hash `[n ^ 0x80; 32]` and envelope `[n ^ 0x5a; 32]`.
fn seed_exposed(
    fx: &mut Fx,
    business_id: &str,
    n: u8,
    state: OperationState,
    max_time: u64,
) -> Exposed {
    let handle = fx.open_new(&OpenRequest {
        business_id: Some(BusinessId::parse(business_id).unwrap()),
        tool: OperationTool::CliPay,
        kind: OperationKind::Pay,
        envelope_xdr: Some("AAAASTORED".to_owned()),
        intent: IntentSlot::Canonical {
            intent_digest: [n; 32],
            intent: serde_json::json!({ "op": "pay", "n": n }),
        },
        prepared_decision: Some(serde_json::json!({ "decision": "allow" })),
        rule_ttl_ms: None,
    });
    let tx_hash = [n ^ 0x80; 32];
    let envelope = [n ^ 0x5a; 32];
    let request = fx.operation_mint_request(
        &handle,
        DomainBinding::Transaction {
            unsigned_envelope_sha256: [n; 32],
            tx_hash,
            source: SELECTION_SOURCE.to_owned(),
            sequence: 100 + i64::from(n),
            max_time: (max_time > 0).then_some(max_time),
        },
        fx.policy(),
        vec![],
    );
    let started = fx
        .recorder()
        .begin_attempt(
            &handle,
            &AttemptRequest {
                envelope: Some(AttemptEnvelope {
                    xdr: "AAAAENVELOPE".to_owned(),
                    unsigned_envelope_sha256: match handle.intent() {
                        IntentSlot::Envelope {
                            unsigned_envelope_sha256,
                            ..
                        } => *unsigned_envelope_sha256,
                        IntentSlot::Canonical { .. } | IntentSlot::X402 { .. } => [0xee; 32],
                    },
                }),
                authorization: AttemptAuthorization::Mint(Box::new(request.clone())),
                send_by_ms: u64::MAX,
            },
        )
        .unwrap();
    fx.claim(&request, started.minted.as_ref().unwrap());
    fx.recorder()
        .expose(
            handle.id(),
            started.attempt_index,
            &ExposureIdentity::Classic {
                envelope_sha256: envelope,
                tx_hash,
                sequence: 100 + i64::from(n),
                max_time,
                receipt: stellar_agent_core::hex::encode(&envelope),
            },
            Some(10),
        )
        .unwrap();
    if state == OperationState::NotSent {
        fx.recorder()
            .seed_legacy_not_sent(handle.id(), started.attempt_index)
            .unwrap();
    } else if state != OperationState::Sending {
        fx.recorder()
            .transition(
                handle.id(),
                Some(started.attempt_index),
                state,
                &TransitionEvidence::default(),
            )
            .unwrap();
    }
    Exposed {
        operation: handle.id(),
        tx_hash,
        envelope: stellar_agent_core::hex::encode(&envelope),
    }
}

/// An authenticated hold of `tx_hash` under `envelope`, taken `age_ms` before
/// the fixture clock, with signed bound `max_time` (zero for none).
fn seed_hold(fx: &Fx, tx_hash: &[u8; 32], envelope: &str, age_ms: u64, max_time: u64) {
    let since = SELECTION_T0 - age_ms;
    fx.store
        .record_pending(
            &fx.profile,
            &[WindowEntry::new(
                StateKey::new("selection", 1, "native", 86_400),
                since,
                75,
                WindowLimit::Amount {
                    asset: "native".to_owned(),
                    window: "1d".to_owned(),
                    max_stroops: 1_000_000,
                },
            )],
            &SubmissionHold {
                destinations: Default::default(),
                chain_scope: ChainScope::for_chain(fx.profile.chain_id),
                id: envelope.to_owned(),
                tx_hash: stellar_agent_core::hex::encode(tx_hash),
                source: SELECTION_SOURCE.to_owned(),
                sequence: 7,
                max_time,
                pending_since_ms: since,
                submission_ledger: 1_000,
                submission_anchor: None,
                operator_required: false,
            },
        )
        .unwrap();
}

/// A signed bound an hour past the fixture clock.
fn open_bound() -> u64 {
    SELECTION_T0 / 1_000 + 3_600
}

/// A primary that reports every transaction missing inside retention.
async fn selection_primary() -> wiremock::MockServer {
    let server = wiremock::MockServer::start().await;
    wiremock::Mock::given(wiremock::matchers::method("POST"))
        .respond_with(|request: &wiremock::Request| {
            let body: serde_json::Value = serde_json::from_slice(&request.body).unwrap();
            let result = match body["method"].as_str() {
                Some("getNetwork") => {
                    stellar_agent_test_support::signed_envelope::get_network_result(
                        stellar_agent_core::profile::caip2::TESTNET_PASSPHRASE,
                    )
                }
                Some("getHealth") => serde_json::json!({
                    "status": "healthy",
                    "latestLedger": 2_000,
                    "oldestLedger": 1,
                    "ledgerRetentionWindow": 1_999,
                    "latestLedgerCloseTime": crate::clock::now_ms().unwrap() / 1_000,
                    "oldestLedgerCloseTime": 1,
                }),
                Some("getLedgers") => serde_json::json!({
                    "latestLedger": 2_000,
                    "latestLedgerCloseTime": (SELECTION_T0 / 1_000).to_string(),
                    "oldestLedger": 1,
                    "oldestLedgerCloseTime": 1,
                    "cursor": "2000",
                    "ledgers": [],
                }),
                _ => serde_json::json!({
                    "status": "NOT_FOUND",
                    "latestLedger": 2_000,
                    "oldestLedger": 1,
                }),
            };
            wiremock::ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "jsonrpc": "2.0",
                "id": body["id"],
                "result": result,
            }))
        })
        .mount(&server)
        .await;
    server
}

/// Runs recovery against the shared Testnet endpoints and keeps their request logs.
async fn selection_recovery(
    fx: &Fx,
) -> (
    crate::policy_state::RecoveryReport,
    [wiremock::MockServer; 2],
) {
    let primary = selection_primary().await;
    let oracle = selection_primary().await;
    let client = StellarRpcClient::new(&primary.uri()).unwrap();
    let oracle_client = StellarRpcClient::new(&oracle.uri()).unwrap();
    let writer = Arc::new(Mutex::new(
        AuditWriter::open(fx.profile.audit_log_path.clone(), None).unwrap(),
    ));
    let report = crate::policy_state::recovery::recover_outcomes(
        &fx.store,
        &fx.profile,
        crate::policy_state::recovery::EndpointPair::from_clients(&client, Some(&oracle_client)),
        &writer,
        None,
    )
    .await
    .unwrap();
    (report, [primary, oracle])
}

/// The `getTransaction` hashes `server` was asked about, in order, and the
/// number of requests of any method.
async fn lookups(server: &wiremock::MockServer) -> (Vec<String>, usize) {
    let requests = server.received_requests().await.unwrap();
    let hashes = requests
        .iter()
        .filter_map(|request| {
            let body: serde_json::Value = serde_json::from_slice(&request.body).unwrap();
            (body["method"] == "getTransaction").then(|| {
                body["params"]["hash"]
                    .as_str()
                    .unwrap_or_default()
                    .to_owned()
            })
        })
        .collect();
    (hashes, requests.len())
}

fn pending_ids(fx: &Fx) -> Vec<String> {
    fx.store
        .pending_reservations(&fx.profile)
        .unwrap()
        .into_iter()
        .map(|hold| hold.id)
        .collect()
}

/// The recovery run state the authenticated window holds for `tx_hash`:
/// each attempt's normalized run view, reservation count and stop.
fn run_state(fx: &Fx, tx_hash: &[u8; 32]) -> String {
    let status = crate::policy_state::OperationStatus::new(&fx.store, &fx.profile);
    let report = crate::policy_state::RecoveryReport::read(
        &status,
        Some(tx_hash),
        crate::clock::now_ms().unwrap(),
    )
    .unwrap();
    format!(
        "{:?}",
        report
            .attempts
            .iter()
            .map(|attempt| (&attempt.view, attempt.reservations, &attempt.stop))
            .collect::<Vec<_>>()
    )
}

/// The window file's authenticated image, after its 32-byte tag.
fn window_json(fx: &Fx) -> serde_json::Value {
    let bytes = std::fs::read(fx.store.path()).unwrap();
    serde_json::from_slice(&bytes[32..]).unwrap()
}

fn stage_trace() -> Vec<&'static str> {
    RECOVERY_STAGE_TRACE.with_borrow_mut(std::mem::take)
}

fn no_writer() -> Result<Arc<Mutex<AuditWriter>>, WalletError> {
    Err(WalletError::Validation(
        stellar_agent_core::error::ValidationError::OperationUnknown,
    ))
}

/// One status lookup of `tx_hash` against `servers`: the primary, then the
/// oracle when there is one. Without `writer` another process holds the lock.
pub(crate) async fn selection_status(
    fx: &Fx,
    profile_name: &str,
    tx_hash: &str,
    servers: &[wiremock::MockServer],
    settle: bool,
    retry_recovery: bool,
    writer: Option<&Arc<Mutex<AuditWriter>>>,
) -> StatusOutcome {
    let clients: Vec<_> = servers
        .iter()
        .map(|server| StellarRpcClient::new(&server.uri()).unwrap())
        .collect();
    let request = StatusRequest {
        profile: &fx.profile,
        profile_name,
        tx_hash,
        window: &fx.store,
        client: &clients[0],
        oracle: clients.get(1),
        retry_recovery,
        surface: RecoverySurface::CliStatus,
    };
    let approval_dir = || -> Result<PathBuf, StateDirError> { Err(StateDirError) };
    let writer = || {
        writer.cloned().ok_or_else(|| {
            stellar_agent_core::audit_log::audit_writer_refusal(
                profile_name,
                &stellar_agent_core::audit_log::WriterError::FileLocked,
            )
        })
    };
    if settle {
        transaction_status(request, approval_dir, writer).await
    } else {
        transaction_status_unsettled(request, approval_dir, writer).await
    }
    .unwrap()
}

fn assert_writer_locked(outcome: &StatusOutcome, context: &str) {
    assert!(
        outcome
            .recovery
            .refusal
            .as_ref()
            .and_then(|refusal| refusal.message.as_deref())
            .is_some_and(|message| {
                message.contains(stellar_agent_core::audit_log::AUDIT_WRITER_LOCKED)
            }),
        "{context}: expected a held writer refusal: {outcome:?}"
    );
}

/// A dispatch pass whose stored business-id read fails runs the legacy
/// stage alone: its trace has no recovery stage, it is no recovery result,
/// and it fails no dispatch. The control, with no business id on the same
/// mainnet profile and a readable window, reaches the recovery stage.
#[tokio::test(flavor = "current_thread")]
#[serial_test::serial(clock)]
#[serial_test::serial]
async fn unreadable_stored_id_read_selects_the_legacy_stage() {
    let (_home, _root) = selection_home();
    let fx = Fx::new();
    let client = StellarRpcClient::new("http://127.0.0.1:1").unwrap();

    stage_trace();
    let control = reconcile_dispatch(
        &fx.profile,
        &fx.store,
        &client,
        None,
        None,
        SELECTION_T0,
        None,
        no_writer,
    )
    .await;
    assert!(stage_trace().contains(&"recovery"), "{control:?}");

    std::fs::write(fx.store.path(), b"an unreadable window").unwrap();
    let selections = crate::submission_flow::settlement_selections_for_test();
    let pass = reconcile_dispatch(
        &fx.profile,
        &fx.store,
        &client,
        None,
        None,
        SELECTION_T0,
        Some("order-1"),
        no_writer,
    )
    .await;
    let trace = stage_trace();
    assert!(!trace.contains(&"recovery"), "{trace:?}");
    assert!(trace.contains(&"legacy"), "{trace:?}");
    assert!(
        matches!(pass, ReconcilePass::Failed(_) | ReconcilePass::Completed(_)),
        "{pass:?}"
    );
    assert_eq!(
        crate::submission_flow::settlement_selections_for_test(),
        selections + 1,
        "one shared selection decides the pass"
    );
}

/// On mainnet a dispatch pass whose business id the window already stores
/// replays as the legacy stage alone, while an unstored or unparsable id
/// runs the recovery stage.
#[tokio::test(flavor = "current_thread")]
#[serial_test::serial(clock)]
#[serial_test::serial]
async fn a_stored_business_id_replays_the_legacy_stage() {
    let (_home, _root) = selection_home();
    let mut fx = Fx::new();
    fx.open_new(&OpenRequest {
        business_id: Some(BusinessId::parse("order-stored").unwrap()),
        tool: OperationTool::CliPay,
        kind: OperationKind::Pay,
        envelope_xdr: Some("AAAASTORED".to_owned()),
        intent: IntentSlot::Canonical {
            intent_digest: [0x71; 32],
            intent: serde_json::json!({ "op": "pay" }),
        },
        prepared_decision: Some(serde_json::json!({ "decision": "allow" })),
        rule_ttl_ms: None,
    });
    let client = StellarRpcClient::new("http://127.0.0.1:1").unwrap();
    for (business_id, recovery) in [
        (Some("order-stored"), false),
        (Some("order-new"), true),
        (Some("has space"), true),
    ] {
        stage_trace();
        let pass = reconcile_dispatch(
            &fx.profile,
            &fx.store,
            &client,
            None,
            None,
            SELECTION_T0,
            business_id,
            no_writer,
        )
        .await;
        assert_eq!(
            stage_trace().contains(&"recovery"),
            recovery,
            "{business_id:?}: {pass:?}"
        );
    }
}

/// A protected hash that only authenticated window material records, here an
/// authorization minted outside any operation, with no receipt, no hold and
/// no attempt, is wallet-owned: the unsettled lookup answers `UNKNOWN` with
/// no primary request, including Testnet after protection is disabled.
/// Settling status recovers the Testnet hash only while the profile is protected.
/// A hash nothing records keeps the primary lookup.
#[tokio::test(flavor = "current_thread")]
#[serial_test::serial(clock)]
#[serial_test::serial]
async fn a_window_owned_hash_uses_checked_recovery_only() {
    let (_home, _root) = selection_home();
    for testnet in [false, true] {
        let mut fx = if testnet {
            testnet_fx("owned", true)
        } else {
            Fx::new()
        };
        let binding = DomainBinding::Transaction {
            unsigned_envelope_sha256: [0x44; 32],
            tx_hash: [0x45; 32],
            source: SELECTION_SOURCE.to_owned(),
            sequence: 145,
            max_time: None,
        };
        let request = fx.mint_request(binding, fx.policy(), vec![]);
        let minted = fx.store.mint_authorization(&fx.profile, &request).unwrap();
        if testnet {
            fx.claim(&request, &minted);
            switch(&mut fx, "owned", false);
        }
        // A receipt alone records a hash as well.
        let receipts = stellar_agent_core::profile::receipt::ReceiptStore::open("owned").unwrap();
        receipts
            .try_begin(
                &"47".repeat(32),
                &"48".repeat(32),
                SELECTION_SOURCE,
                7,
                0,
                1_000,
            )
            .unwrap();
        receipts.mark_submitted(&"47".repeat(32)).unwrap();
        for (target, owned) in [
            ("45".repeat(32), true),
            ("48".repeat(32), true),
            ("46".repeat(32), false),
        ] {
            let servers = [selection_primary().await];
            let outcome =
                selection_status(&fx, "owned", &target, &servers, false, false, None).await;
            let (hashes, _) = lookups(&servers[0]).await;
            if owned {
                assert_writer_locked(&outcome, &target);
                assert_eq!(outcome.chain_status, "UNKNOWN", "{outcome:?}");
                assert!(hashes.is_empty(), "{hashes:?}");
            } else {
                assert_eq!(hashes, std::slice::from_ref(&target), "{outcome:?}");
            }
        }
        if testnet {
            fx.clock.set(SELECTION_T0 + 400_000);
            let writer = Arc::new(Mutex::new(
                AuditWriter::open(fx.profile.audit_log_path.clone(), None).unwrap(),
            ));
            for profile_protected in [false, true] {
                switch(&mut fx, "owned", profile_protected);
                let servers = [selection_primary().await, selection_primary().await];
                let target = "45".repeat(32);
                let outcome =
                    selection_status(&fx, "owned", &target, &servers, true, false, Some(&writer))
                        .await;
                if profile_protected {
                    for server in &servers {
                        assert_eq!(lookups(server).await.0, vec![target.clone()], "{outcome:?}");
                    }
                    assert!(outcome.recovery.subject.is_some(), "{outcome:?}");
                } else {
                    assert_eq!(outcome.chain_status, "UNKNOWN", "{outcome:?}");
                    for server in &servers {
                        assert_eq!(lookups(server).await.1, 0, "{outcome:?}");
                    }
                }
            }
        }
    }
}

/// On testnet every dispatch pass keeps each target's retained
/// requirements: in a window holding a protected-origin and a
/// standard-origin operation, the full, legacy and dispatch passes ask the
/// primary only about the standard target's hold and keep the protected one.
/// Recovery runs only while the profile is protected and requires its writer
/// and checked pair. A stored business id replays as the legacy stage;
/// each full or dispatch pass makes one shared selection.
#[tokio::test(flavor = "current_thread")]
#[serial_test::serial(clock)]
#[serial_test::serial]
async fn scheduling_keeps_each_targets_retained_requirements() {
    let (_home, _root) = selection_home();
    let mut fx = testnet_fx("sched-mixed", false);
    let older: Vec<_> = (3..8)
        .map(|n| {
            seed_exposed(
                &mut fx,
                &format!("ordinary-sending-{n}"),
                n,
                OperationState::Sending,
                0,
            )
        })
        .collect();
    fx.clock.set(SELECTION_T0 + 10);
    switch(&mut fx, "sched-mixed", true);
    let protected = seed_exposed(&mut fx, "sched-protected", 1, OperationState::Sending, 0);
    switch(&mut fx, "sched-mixed", false);
    let standard = seed_exposed(
        &mut fx,
        "sched-standard",
        2,
        OperationState::SentOutcomeUnknown,
        0,
    );
    seed_hold(
        &fx,
        &protected.tx_hash,
        &protected.envelope,
        400_000,
        open_bound(),
    );
    seed_hold(
        &fx,
        &standard.tx_hash,
        &standard.envelope,
        400_000,
        open_bound(),
    );
    let runs = |fx: &Fx| {
        [
            run_state(fx, &protected.tx_hash),
            run_state(fx, &standard.tx_hash),
        ]
    };
    let runs_before = runs(&fx);

    for profile_protected in [false, true] {
        switch(&mut fx, "sched-mixed", profile_protected);
        for mode in ["full", "legacy", "dispatch-new", "dispatch-replay"] {
            let server = selection_primary().await;
            let client = StellarRpcClient::new(&server.uri()).unwrap();
            let selections = crate::submission_flow::settlement_selections_for_test();
            stage_trace();
            let pass = match mode {
                "full" => {
                    reconcile_pass(
                        &fx.profile,
                        &fx.store,
                        &client,
                        None,
                        None,
                        SELECTION_T0,
                        no_writer,
                    )
                    .await
                }
                "legacy" => {
                    reconcile_legacy_pass(
                        &fx.profile,
                        &fx.store,
                        &client,
                        None,
                        None,
                        SELECTION_T0,
                        no_writer,
                    )
                    .await
                }
                _ => {
                    reconcile_dispatch(
                        &fx.profile,
                        &fx.store,
                        &client,
                        None,
                        None,
                        SELECTION_T0,
                        Some(if mode == "dispatch-new" {
                            "sched-new"
                        } else {
                            "sched-protected"
                        }),
                        no_writer,
                    )
                    .await
                }
            };
            let recover = profile_protected && matches!(mode, "full" | "dispatch-new");
            let report = match &pass {
                ReconcilePass::RecoveryFailed { legacy, .. } if recover => legacy,
                ReconcilePass::Completed(report) if !recover => report,
                _ => panic!("{mode}: {pass:?}"),
            };
            assert_eq!(stage_trace().contains(&"recovery"), recover, "{mode}");
            // A pass that requests the recovery stage asks the shared selection
            // once; the legacy pass requests none, so it has nothing to select.
            assert_eq!(
                crate::submission_flow::settlement_selections_for_test(),
                selections + usize::from(mode != "legacy"),
                "{mode}"
            );
            let (asked, _) = lookups(&server).await;
            assert_eq!(asked, vec![standard.hash_hex()], "{mode}: {report:?}");
            assert_eq!(report.examined, 1, "{mode}: {report:?}");
            assert!(
                pending_ids(&fx).contains(&protected.envelope),
                "{mode}: the protected hold stays"
            );
            assert_eq!(runs(&fx), runs_before, "{mode}: no recovery run changes");
        }
    }
    fx.clock.set(SELECTION_T0 + 400_000);
    let standard_before = run_state(&fx, &standard.tx_hash);
    let (report, [primary, oracle]) = selection_recovery(&fx).await;
    assert_eq!(
        lookups(&primary).await.0,
        vec![protected.hash_hex()],
        "{report:?}"
    );
    assert_eq!(
        lookups(&oracle).await.0,
        vec![protected.hash_hex()],
        "{report:?}"
    );
    assert_eq!(run_state(&fx, &standard.tx_hash), standard_before);
    for ordinary in older {
        assert_eq!(
            crate::policy_state::OperationStatus::new(&fx.store, &fx.profile)
                .projection(&ordinary.operation)
                .unwrap()
                .unwrap()
                .state,
            OperationState::Sending,
            "paired recovery never promotes an ordinary attempt"
        );
    }
}

/// Under a protected profile, paired recovery releases only the retained
/// protected terminal obligation of a mixed Testnet window. Both attempts
/// were closed as not sent by a version that allowed this after exposure.
#[tokio::test(flavor = "current_thread")]
#[serial_test::serial(clock)]
#[serial_test::serial]
async fn recovery_releases_only_protected_testnet_obligations() {
    let (_home, _root) = selection_home();
    let mut fx = testnet_fx("release-mixed", false);
    let ordinary = seed_exposed(
        &mut fx,
        "release-ordinary",
        1,
        OperationState::NotSent,
        open_bound(),
    );
    switch(&mut fx, "release-mixed", true);
    let protected = seed_exposed(
        &mut fx,
        "release-protected",
        2,
        OperationState::NotSent,
        open_bound(),
    );
    switch(&mut fx, "release-mixed", false);
    let status = crate::policy_state::OperationStatus::new(&fx.store, &fx.profile);
    assert_eq!(status.release_candidates(None).unwrap().len(), 1);
    assert_eq!(
        status
            .release_candidates(Some(&protected.tx_hash))
            .unwrap()
            .len(),
        1
    );
    assert!(
        status
            .release_candidates(Some(&ordinary.tx_hash))
            .unwrap()
            .is_empty()
    );
    fx.clock.set((open_bound() + 1) * 1_000);
    switch(&mut fx, "release-mixed", true);
    let (report, [primary, oracle]) = selection_recovery(&fx).await;
    let status = crate::policy_state::OperationStatus::new(&fx.store, &fx.profile);
    assert!(
        status.release_candidates(None).unwrap().is_empty(),
        "{report:?}"
    );
    let wire = window_json(&fx);
    for (operation, released) in [(ordinary.operation, false), (protected.operation, true)] {
        let id = serde_json::to_value(operation).unwrap();
        let authorization = wire["authorizations"]
            .as_array()
            .unwrap()
            .iter()
            .find(|record| record["operation"]["operation_id"] == id)
            .unwrap();
        assert_eq!(
            !authorization["native_release"].is_null(),
            released,
            "{authorization}"
        );
    }
    for server in [&primary, &oracle] {
        let (hashes, requests) = lookups(server).await;
        assert!(hashes.is_empty(), "{report:?}");
        assert_eq!(requests, 2, "one identity and health read: {report:?}");
    }
}

/// A recovery subject stored under protection keeps its own unlinked hold
/// ambiguous after a switch to standard: neither status lookup nor the
/// dispatch pass asks the primary about it. A hold of another transaction
/// taken after the switch stays ordinary.
#[tokio::test(flavor = "current_thread")]
#[serial_test::serial(clock)]
#[serial_test::serial]
async fn a_stored_recovery_subject_keeps_its_own_hold_ambiguous() {
    let (_home, _root) = selection_home();
    let name = "subject-evidence";
    let mut fx = testnet_fx(name, true);
    let (protected, protected_envelope) = ([0x51; 32], "c5".repeat(32));
    let protected_hex = stellar_agent_core::hex::encode(&protected);
    seed_hold(&fx, &protected, &protected_envelope, 400_000, 0);
    let writer = Arc::new(Mutex::new(
        AuditWriter::open(fx.profile.audit_log_path.clone(), None).unwrap(),
    ));
    let servers = [selection_primary().await, selection_primary().await];
    let outcome = selection_status(
        &fx,
        name,
        &protected_hex,
        &servers,
        true,
        false,
        Some(&writer),
    )
    .await;
    let wire = window_json(&fx);
    let [subject] = wire["detached_recovery"].as_array().unwrap().as_slice() else {
        panic!("one stored subject: {outcome:?}");
    };
    assert_eq!(subject["tx_hash"], protected_hex, "{outcome:?}");

    switch(&mut fx, name, false);
    let ordinary = [0x52; 32];
    seed_hold(&fx, &ordinary, &"c6".repeat(32), 400_000, 0);
    for settle in [true, false] {
        let servers = [selection_primary().await];
        let outcome = selection_status(
            &fx,
            name,
            &protected_hex,
            &servers,
            settle,
            false,
            Some(&writer),
        )
        .await;
        assert_eq!(
            outcome.chain_status, "UNKNOWN",
            "settle={settle}: {outcome:?}"
        );
        assert_eq!(
            lookups(&servers[0]).await.1,
            0,
            "settle={settle}: {outcome:?}"
        );
    }
    let server = selection_primary().await;
    let client = StellarRpcClient::new(&server.uri()).unwrap();
    let report = fx
        .store
        .reconcile_due(&fx.profile, &client, None, SELECTION_T0, RECONCILE_BUDGET)
        .await
        .unwrap();
    assert_eq!(
        lookups(&server).await.0,
        vec![stellar_agent_core::hex::encode(&ordinary)],
        "{report:?}"
    );
    assert!(pending_ids(&fx).contains(&protected_envelope), "{report:?}");
}

/// The direct reconciliation entries never route a protected or ambiguous
/// testnet hold through the primary-only pass: `reconcile_one`,
/// `reconcile_due` and a hold rebuilt from its receipt keep it pending and
/// send no request, for each kind of evidence.
/// A hold linked to a standard-origin operation and an unlinked hold in a
/// window without evidence settle as ordinary, asking the primary once.
#[tokio::test(flavor = "current_thread")]
#[serial_test::serial(clock)]
#[serial_test::serial]
async fn direct_reconciliation_retains_protected_testnet() {
    let (_home, root) = selection_home();
    // (label, profile setting, stored file setting, protected record,
    //  unlinked mint, link the hold to the record, kept)
    #[allow(
        clippy::type_complexity,
        reason = "one literal row per case keeps the matrix readable"
    )]
    let cases: [(&str, bool, Option<bool>, Option<bool>, bool, bool, bool); 7] = [
        ("protected profile", true, None, None, false, false, true),
        (
            "protected stored file",
            false,
            Some(true),
            None,
            false,
            false,
            true,
        ),
        (
            "protected record",
            false,
            None,
            Some(true),
            false,
            false,
            true,
        ),
        (
            "linked protected",
            false,
            None,
            Some(true),
            false,
            true,
            true,
        ),
        ("unlinked mint", false, None, None, true, false, true),
        (
            "linked standard",
            false,
            None,
            Some(false),
            false,
            true,
            false,
        ),
        ("ordinary", false, None, None, false, false, false),
    ];
    for (n, (label, profile_protected, stored, record, mint, linked, kept)) in
        cases.into_iter().enumerate()
    {
        let name = format!("direct-{n}");
        let mut fx = testnet_fx(&name, record.unwrap_or(profile_protected));
        let exposed = record.map(|_| {
            seed_exposed(
                &mut fx,
                &format!("direct-op-{n}"),
                10,
                OperationState::SentOutcomeUnknown,
                0,
            )
        });
        switch(&mut fx, &name, profile_protected);
        if mint {
            let request = fx.mint_request(
                DomainBinding::Transaction {
                    unsigned_envelope_sha256: [0x44; 32],
                    tx_hash: [0x45; 32],
                    source: SELECTION_SOURCE.to_owned(),
                    sequence: 9,
                    max_time: None,
                },
                fx.policy(),
                vec![],
            );
            fx.store
                .mint_authorization(&fx.profile, &request)
                .unwrap_or_else(|error| {
                    panic!("{label}: a testnet mint outside an operation: {error}")
                });
        }
        let (hash, envelope) = match (&exposed, linked) {
            (Some(exposed), true) => (exposed.tx_hash, exposed.envelope.clone()),
            _ => ([0x30 + u8::try_from(n).unwrap(); 32], "c1".repeat(32)),
        };
        let store = match stored {
            Some(protected) => {
                let dir = root.path().join(format!("profiles-{n}"));
                stellar_agent_core::profile::loader::save_to_dir(
                    &name,
                    &selection_profile(&name, protected, root.path()),
                    &dir,
                )
                .unwrap();
                PersistedWindowStore::at_path(fx.store.path().to_owned())
                    .with_profile_directory(&name, dir)
            }
            None => PersistedWindowStore::at_path(fx.store.path().to_owned()),
        };
        seed_hold(&fx, &hash, &envelope, 400_000, open_bound());

        for entry in ["one", "due"] {
            let server = selection_primary().await;
            let client = StellarRpcClient::new(&server.uri()).unwrap();
            let report = match entry {
                "one" => store
                    .reconcile_one(&fx.profile, &client, None, &envelope, SELECTION_T0)
                    .await
                    .unwrap(),
                _ => store
                    .reconcile_due(&fx.profile, &client, None, SELECTION_T0, RECONCILE_BUDGET)
                    .await
                    .unwrap(),
            };
            let (asked, requests) = lookups(&server).await;
            let label = format!("{label} {entry}: {report:?}");
            if kept {
                assert_eq!(requests, 0, "{label}");
                assert_eq!(report.released, 0, "{label}");
                assert!(pending_ids(&fx).contains(&envelope), "{label}");
            } else {
                assert_eq!(
                    asked,
                    vec![stellar_agent_core::hex::encode(&hash)],
                    "{label}"
                );
            }
        }

        // A hold rebuilt from its receipt alone is classified the same way.
        if kept && !linked {
            let receipts_dir = root.path().join(format!("receipts-{n}"));
            let receipts =
                stellar_agent_core::profile::receipt::ReceiptStore::open_at(&receipts_dir, &name)
                    .unwrap();
            let rebuilt = "d4".repeat(32);
            receipts
                .try_begin(
                    &rebuilt,
                    &"d5".repeat(32),
                    SELECTION_SOURCE,
                    7,
                    open_bound(),
                    1_000,
                )
                .unwrap();
            receipts.mark_submitted(&rebuilt).unwrap();
            let server = selection_primary().await;
            let client = StellarRpcClient::new(&server.uri()).unwrap();
            let report = store
                .reconcile_one(
                    &fx.profile,
                    &client,
                    Some(&receipts),
                    &rebuilt,
                    SELECTION_T0,
                )
                .await
                .unwrap();
            assert_eq!(report.examined, 1, "{label} rebuilt: {report:?}");
            assert_eq!(lookups(&server).await.1, 0, "{label} rebuilt: {report:?}");
        }
    }
}

/// Kept holds never starve an ordinary one: behind `RECONCILE_BUDGET` older
/// ambiguous holds, a hold linked to a standard-origin operation is still
/// examined and asked about in one `reconcile_due` pass. A kept hold past
/// its accounting horizon still ends by accounting expiry with no request.
#[tokio::test(flavor = "current_thread")]
#[serial_test::serial(clock)]
#[serial_test::serial]
async fn kept_holds_leave_the_budget_and_still_expire() {
    let (_home, root) = selection_home();
    let mut fx = testnet_fx("budget", true);
    seed_exposed(
        &mut fx,
        "budget-protected",
        1,
        OperationState::SentOutcomeUnknown,
        0,
    );
    switch(&mut fx, "budget", false);
    let standard = seed_exposed(
        &mut fx,
        "budget-standard",
        2,
        OperationState::SentOutcomeUnknown,
        0,
    );
    for i in 0..RECONCILE_BUDGET {
        let n = 0x60 + u8::try_from(i).unwrap();
        seed_hold(
            &fx,
            &[n; 32],
            &format!("{n:02x}").repeat(32),
            900_000 + 1_000 * u64::try_from(i).unwrap(),
            open_bound(),
        );
    }
    seed_hold(
        &fx,
        &standard.tx_hash,
        &standard.envelope,
        400_000,
        open_bound(),
    );
    let server = selection_primary().await;
    let client = StellarRpcClient::new(&server.uri()).unwrap();
    let report = fx
        .store
        .reconcile_due(&fx.profile, &client, None, SELECTION_T0, RECONCILE_BUDGET)
        .await
        .unwrap();
    assert_eq!(
        lookups(&server).await.0,
        vec![standard.hash_hex()],
        "{report:?}"
    );
    assert_eq!(report.examined, 1, "{report:?}");
    assert_eq!(pending_ids(&fx).len(), RECONCILE_BUDGET + 1, "{report:?}");

    // An ambiguous hold whose horizon passed ends by accounting expiry.
    let past = SELECTION_T0 / 1_000 - 3 * 86_400;
    let expiring = "e7".repeat(32);
    let since_ms = SELECTION_T0 - 400_000;
    fx.store
        .record_pending(
            &fx.profile,
            &[WindowEntry::new(
                StateKey::new("selection", 1, "native", 86_400),
                since_ms,
                75,
                WindowLimit::Amount {
                    asset: "native".to_owned(),
                    window: "1d".to_owned(),
                    max_stroops: 1_000_000,
                },
            )],
            &SubmissionHold {
                destinations: Default::default(),
                chain_scope: ChainScope::for_chain(fx.profile.chain_id),
                id: expiring.clone(),
                tx_hash: "e8".repeat(32),
                source: SELECTION_SOURCE.to_owned(),
                sequence: 7,
                max_time: past,
                pending_since_ms: since_ms,
                submission_ledger: 1_000,
                submission_anchor: None,
                operator_required: false,
            },
        )
        .unwrap();
    for entry in ["due", "one"] {
        let server = selection_primary().await;
        let client = StellarRpcClient::new(&server.uri()).unwrap();
        let report = if entry == "due" {
            fx.store
                .reconcile_due(&fx.profile, &client, None, SELECTION_T0, RECONCILE_BUDGET)
                .await
                .unwrap()
        } else {
            fx.store
                .reconcile_one(&fx.profile, &client, None, &expiring, SELECTION_T0)
                .await
                .unwrap()
        };
        if entry == "due" {
            assert_eq!(report.released, 1, "{entry}: {report:?}");
            assert_eq!(
                lookups(&server).await.0,
                vec![standard.hash_hex()],
                "{entry}: {report:?}"
            );
        } else {
            assert_eq!(
                report.examined, 0,
                "{entry}: the expired hold is gone: {report:?}"
            );
            assert_eq!(lookups(&server).await.1, 0, "{entry}: {report:?}");
        }
        assert!(!pending_ids(&fx).contains(&expiring), "{entry}: {report:?}");
    }

    // On mainnet this pass settles no chain answer, so every unexpired hold
    // leaves the budget and one pass expires the hold behind them.
    let fx = Fx::new();
    for n in 0..RECONCILE_BUDGET {
        let n = 0x60 + u8::try_from(n).unwrap();
        seed_hold(
            &fx,
            &[n; 32],
            &format!("{n:02x}").repeat(32),
            900_000,
            open_bound(),
        );
    }
    // The unreadable receipt file concerns no selected hold, so the pass
    // reports no receipt failure.
    let receipts_dir = root.path().join("unreadable-receipts");
    let receipts =
        stellar_agent_core::profile::receipt::ReceiptStore::open_at(&receipts_dir, "budget")
            .unwrap();
    std::fs::write(receipts.file_path().unwrap(), b"corrupt").unwrap();
    assert!(receipts.all().is_err());
    let server = selection_primary().await;
    let client = StellarRpcClient::new(&server.uri()).unwrap();
    let pass = |receipts| {
        fx.store.reconcile_due(
            &fx.profile,
            &client,
            receipts,
            SELECTION_T0,
            RECONCILE_BUDGET,
        )
    };
    let report = pass(Some(&receipts)).await.unwrap();
    assert_eq!(report.examined, 0, "{report:?}");
    assert_eq!(report.receipt_write_failed, 0, "{report:?}");
    assert_eq!(report.receipt_write_error, None, "{report:?}");

    seed_hold(&fx, &[0xe8; 32], &expiring, 400_000, past);
    let report = pass(None).await.unwrap();
    assert_eq!(report.examined, 1, "{report:?}");
    assert_eq!(report.released, 1, "{report:?}");
    assert_eq!(pending_ids(&fx).len(), RECONCILE_BUDGET, "{report:?}");
    assert!(!pending_ids(&fx).contains(&expiring), "{report:?}");
    assert_eq!(lookups(&server).await.1, 0, "mainnet sends no request");
}

/// The library status facade reads a protected testnet target from its
/// cached results in the settling and the unsettled lookup alike: no
/// primary request, `UNKNOWN`, its attempt as `NeedsEvidence` without a
/// retry advice when the writer is unavailable. An unresolved cancelled
/// pair keeps its record through compaction. A
/// standard-origin target keeps the primary lookup.
#[tokio::test(flavor = "current_thread")]
#[serial_test::serial(clock)]
#[serial_test::serial]
async fn protected_testnet_status_reads_cached_results() {
    let (_home, _root) = selection_home();
    let mut fx = testnet_fx("status-cached", true);
    let protected = seed_exposed(
        &mut fx,
        "cached-protected",
        1,
        OperationState::SentOutcomeUnknown,
        0,
    );
    let cancelled = seed_exposed(
        &mut fx,
        "cached-cancelled",
        3,
        OperationState::SentOutcomeUnknown,
        0,
    );
    fx.recorder()
        .transition(
            cancelled.operation,
            Some(1),
            OperationState::Cancelled,
            &TransitionEvidence {
                clear: Some(ClearForm::Untimed),
                result: Some(OperationResult {
                    tx_hash: Some(cancelled.tx_hash),
                    ..OperationResult::default()
                }),
                ..TransitionEvidence::default()
            },
        )
        .unwrap();
    switch(&mut fx, "status-cached", false);
    let standard = seed_exposed(
        &mut fx,
        "cached-standard",
        2,
        OperationState::SentOutcomeUnknown,
        0,
    );
    let later = SELECTION_T0 + crate::policy_state::operations::TERMINAL_RETENTION_MS + 1_000;
    fx.clock.set(later);
    fx.store.record_and_persist(&fx.profile, &[]).unwrap();
    let cancelled_projection = crate::policy_state::OperationStatus::new(&fx.store, &fx.profile)
        .projection(&cancelled.operation)
        .unwrap()
        .unwrap();
    assert!(
        !cancelled_projection.compacted,
        "the unresolved protected pair prevents compaction"
    );
    let run_before = run_state(&fx, &protected.tx_hash);

    for profile_protected in [true, false] {
        switch(&mut fx, "status-cached", profile_protected);
        for settle in [true, false] {
            for (target, managed) in [
                (protected.hash_hex(), true),
                (cancelled.hash_hex(), true),
                (standard.hash_hex(), false),
            ] {
                let servers = [selection_primary().await];
                let outcome =
                    selection_status(&fx, "status-cached", &target, &servers, settle, true, None)
                        .await;
                let label = format!("profile={profile_protected} settle={settle} {target}");
                let (asked, requests) = lookups(&servers[0]).await;
                if !managed {
                    assert_eq!(asked, vec![target.clone()], "{label}: {outcome:?}");
                    continue;
                }
                assert_writer_locked(&outcome, &label);
                assert_eq!(requests, 0, "{label}: {outcome:?}");
                assert_eq!(outcome.chain_status, "UNKNOWN", "{label}");
                assert_eq!(outcome.ledger, None, "{label}");
                {
                    let [attempt] = outcome.recovery.attempts.as_slice() else {
                        panic!("{label}: one cached attempt: {outcome:?}");
                    };
                    let RecoveryResult::NeedsEvidence { next_action, .. } = &attempt.result else {
                        panic!("{label}: {attempt:?}");
                    };
                    assert!(
                        matches!(
                            next_action,
                            RecoveryAction::TargetedStatus | RecoveryAction::Wait
                        ),
                        "{label}: {next_action:?}"
                    );
                }
            }
        }
    }
    assert_eq!(
        run_state(&fx, &protected.tx_hash),
        run_before,
        "the retry flag starts no run"
    );
}

/// Authenticated committed recovery decisions on a protected testnet record
/// (success, failure, and non-inclusion) project their cached chain status
/// and ledger with zero primary requests in both settling and unsettled
/// lookups, before and after a switch to standard, without invoking any
/// recovery engine. A held writer blocks only outstanding repairs. Once a
/// writer is available, repair writes and acknowledges all three receipts
/// and restores them if removed. After
/// compaction, both lookup modes report UNKNOWN without recovery or requests.
#[tokio::test(flavor = "current_thread")]
#[serial_test::serial(clock)]
#[serial_test::serial]
async fn protected_testnet_committed_decisions_project_and_repair() {
    use crate::policy_state::RecoveryInclusion;
    use crate::policy_state::operations::tests::{
        Checked, FAILED_CODE, commit_checked, envelope_id,
    };
    use stellar_agent_core::profile::receipt::{ReceiptStatus, ReceiptStore, ReleaseEvidence};

    let (_home, _root) = selection_home();
    let name = "status-committed";
    let mut fx = testnet_fx(name, true);
    let (op_succ, commit_succ) = commit_checked(&mut fx, 1, Checked::Succeeded);
    let (op_fail, commit_fail) = commit_checked(&mut fx, 2, Checked::Failed);
    let (op_not_inc, commit_not_inc) = commit_checked(&mut fx, 3, Checked::NotIncluded);

    let cases = [
        (
            "succeeded",
            1_u8,
            commit_succ,
            "SUCCESS",
            Some(120_u32),
            ReceiptStatus::Success,
            None,
            true,
        ),
        (
            "failed",
            2_u8,
            commit_fail,
            "FAILED",
            Some(120_u32),
            ReceiptStatus::Failed {
                code: FAILED_CODE.to_owned(),
            },
            None,
            false,
        ),
        (
            "not_included",
            3_u8,
            commit_not_inc,
            "NOT_FOUND",
            None,
            ReceiptStatus::Ambiguous,
            Some(ReleaseEvidence::ReleasedOnEvidence),
            true,
        ),
    ];

    // Phase 1: without a writer, cached projections answer from authenticated
    // committed decisions with zero primary requests in both profile settings
    // and both settling/unsettled lookups, and owed repair stays pending.
    for profile_protected in [true, false] {
        switch(&mut fx, name, profile_protected);
        for settle in [true, false] {
            for &(label, n, commit_id, expected_chain, expected_ledger, ..) in &cases {
                let tx_hex = stellar_agent_core::hex::encode(&[n ^ 0x80; 32]);
                let servers = [selection_primary().await];
                let outcome =
                    selection_status(&fx, name, &tx_hex, &servers, settle, true, None).await;
                let ctx = format!("{label} profile={profile_protected} settle={settle}");
                assert_eq!(
                    lookups(&servers[0]).await.1,
                    0,
                    "{ctx}: zero primary requests"
                );
                assert_eq!(outcome.chain_status, expected_chain, "{ctx}: {outcome:?}");
                assert_eq!(outcome.ledger, expected_ledger, "{ctx}: {outcome:?}");
                let [attempt] = outcome.recovery.attempts.as_slice() else {
                    panic!("{ctx}: expected one cached attempt: {outcome:?}");
                };
                match label {
                    "succeeded" => assert_eq!(
                        attempt.result,
                        RecoveryResult::Included {
                            status: RecoveryInclusion::Success,
                            ledger: 120,
                        },
                        "{ctx}"
                    ),
                    "failed" => assert_eq!(
                        attempt.result,
                        RecoveryResult::Included {
                            status: RecoveryInclusion::Failed,
                            ledger: 120,
                        },
                        "{ctx}"
                    ),
                    _ => assert!(
                        matches!(attempt.result, RecoveryResult::NeverApplicable { .. }),
                        "{ctx}: {attempt:?}"
                    ),
                }
                assert_writer_locked(&outcome, &ctx);
                let progress = outcome
                    .progress
                    .as_ref()
                    .expect("committed decision reports progress");
                assert_eq!(progress.decision, Some(commit_id), "{ctx}");
                assert!(
                    progress.projection_pending,
                    "{ctx}: repair stays owed when writer is unavailable"
                );
            }
        }
    }

    // Phase 2: with an audit writer on the switched-to-standard profile,
    // both lookups perform owed receipt repair and acknowledge each
    // committed decision with zero primary requests.
    switch(&mut fx, name, false);
    let writer = Arc::new(Mutex::new(
        AuditWriter::open(fx.profile.audit_log_path.clone(), None).unwrap(),
    ));
    for (
        label,
        n,
        commit_id,
        expected_chain,
        expected_ledger,
        expected_status,
        expected_release,
        settle,
    ) in &cases
    {
        let tx_hex = stellar_agent_core::hex::encode(&[n ^ 0x80; 32]);
        let env_hex = envelope_id(*n);
        let servers = [selection_primary().await];
        let outcome = selection_status(
            &fx,
            name,
            &tx_hex,
            &servers,
            *settle,
            true,
            Some(&writer),
        )
        .await;
        for settle in [true, false] {
            let locked = selection_status(&fx, name, &tx_hex, &servers, settle, true, None).await;
            assert_eq!(locked.chain_status, *expected_chain, "{label}");
            assert!(locked.recovery.refusal.is_none(), "{locked:?}");
            assert!(
                !locked.progress.unwrap().projection_pending,
                "{label} settle={settle}"
            );
        }
        assert_eq!(
            lookups(&servers[0]).await.1,
            0,
            "{label}: zero primary requests"
        );
        assert_eq!(outcome.chain_status, *expected_chain, "{label}");
        assert_eq!(outcome.ledger, *expected_ledger, "{label}");
        let progress = outcome.progress.as_ref().expect("progress");
        assert!(
            !progress.projection_pending,
            "{label}: repair clears projection_pending"
        );
        let receipt = ReceiptStore::open(name)
            .unwrap()
            .get(&env_hex)
            .unwrap()
            .unwrap_or_else(|| panic!("{label}: receipt repaired"));
        assert_eq!(&receipt.status, expected_status, "{label}");
        assert_eq!(receipt.ledger, *expected_ledger, "{label}");
        assert_eq!(receipt.release_code, *expected_release, "{label}");
        assert_eq!(
            receipt.settlement_decision_id.as_deref(),
            Some(commit_id.to_hex().as_str()),
            "{label}"
        );
    }
    let committed = crate::policy_state::OperationStatus::new(&fx.store, &fx.profile)
        .committed_decisions(None)
        .unwrap();
    assert_eq!(committed.len(), 3);
    assert!(
        committed.iter().all(|d| d.projected),
        "all three committed decisions are acknowledged: {committed:?}"
    );

    // Phase 3: removing the receipt file and querying unsettled status under
    // the protected profile repairs all three receipts again with zero
    // primary requests.
    let receipt_file = stellar_agent_core::profile::receipt::default_receipts_dir()
        .unwrap()
        .join(format!("{name}.json"));
    std::fs::remove_file(&receipt_file).unwrap();
    switch(&mut fx, name, true);
    for (label, n, commit_id, _, expected_ledger, expected_status, expected_release, _) in &cases {
        let tx_hex = stellar_agent_core::hex::encode(&[n ^ 0x80; 32]);
        let env_hex = envelope_id(*n);
        let servers = [selection_primary().await];
        let outcome =
            selection_status(&fx, name, &tx_hex, &servers, false, false, Some(&writer)).await;
        assert_eq!(
            lookups(&servers[0]).await.1,
            0,
            "{label}: zero primary requests"
        );
        assert!(
            !outcome
                .progress
                .as_ref()
                .expect("progress")
                .projection_pending,
            "{label}"
        );
        let receipt = ReceiptStore::open(name)
            .unwrap()
            .get(&env_hex)
            .unwrap()
            .unwrap_or_else(|| panic!("{label}: receipt restored"));
        assert_eq!(&receipt.status, expected_status, "{label}");
        assert_eq!(receipt.ledger, *expected_ledger, "{label}");
        assert_eq!(receipt.release_code, *expected_release, "{label}");
        assert_eq!(
            receipt.settlement_decision_id.as_deref(),
            Some(commit_id.to_hex().as_str()),
            "{label}"
        );
    }
    let expiry = crate::policy_state::OperationStatus::new(&fx.store, &fx.profile)
        .view(&BusinessId::parse("order-3").unwrap())
        .unwrap()
        .unwrap()
        .execution_expires_at_ms
        .unwrap()
        + 1;
    fx.clock.set(expiry);
    fx.recorder().expire_due(expiry).unwrap();
    fx.clock
        .set(expiry + crate::policy_state::operations::TERMINAL_RETENTION_MS + 1_000);
    fx.store.record_and_persist(&fx.profile, &[]).unwrap();
    for operation in [&op_succ, &op_fail, &op_not_inc] {
        assert!(
            crate::policy_state::OperationStatus::new(&fx.store, &fx.profile)
                .projection(&operation.id())
                .unwrap()
                .unwrap()
                .compacted
        );
    }
    for profile_protected in [false, true] {
        switch(&mut fx, name, profile_protected);
        for settle in [false, true] {
            for (label, n, ..) in &cases {
                let servers = [selection_primary().await];
                let tx_hex = stellar_agent_core::hex::encode(&[n ^ 0x80; 32]);
                let outcome =
                    selection_status(&fx, name, &tx_hex, &servers, settle, false, Some(&writer))
                        .await;
                let ctx = format!("{label}, protected: {profile_protected}, settle: {settle}");
                assert_eq!(outcome.chain_status, "UNKNOWN", "{ctx}: {outcome:?}");
                assert_eq!(outcome.ledger, None, "{ctx}: {outcome:?}");
                assert_eq!(lookups(&servers[0]).await.1, 0, "{ctx}: {outcome:?}");
                assert!(
                    outcome.recovery.status_json().is_none(),
                    "{ctx}: {outcome:?}"
                );
            }
        }
    }
}
