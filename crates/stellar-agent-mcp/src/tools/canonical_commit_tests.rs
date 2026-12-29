//! Canonical activation of the MCP payment, create-account, trustline and
//! claim tools.
//!
//! On mainnet these preparations store the lasting intent under the business
//! id and open an intent-digest approval only when one is required. Their
//! commits look the id up, rebuild the envelope from the stored intent and
//! sign without the preparation's process nonce, envelope or expiry. Payment
//! opens its approval through its own producer, which keeps the recovery
//! binding of the prepared envelope. An envelope record keeps the envelope
//! route, which requires all three fields.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "test-only fixture construction and assertions"
)]

use serde_json::{Value, json};
use stellar_agent_core::approval::subject::SubjectKind;
use stellar_agent_core::approval::{IntentAsset, IntentPayload};
use stellar_agent_network::policy_state::{
    ApprovalState, ApprovalStatus, BusinessId, OperationState, OperationStatus, SlotKind,
};

use super::common::tests::mainnet::{
    ClassicRun, Fixture, Tool, authorizations, fixture_entries, view, wire,
};
use super::common::tests::{
    WallClockGuard, assert_approval_binds_intent, install_wall_clock, sent_deadline,
    sent_transaction, stored_intent,
};

/// The lasting payload `tool`'s fixture arguments name.
fn expected_payload(tool: Tool, f: &Fixture) -> IntentPayload {
    match tool {
        Tool::CreateAccount => IntentPayload::CreateAccount {
            destination: f.envelope.destination().to_owned(),
            starting_balance_stroops: 10_000_000,
        },
        Tool::Trustline => IntentPayload::Trustline {
            issuer: stellar_agent_test_support::signed_envelope::account_id_for_seed([7; 32]),
            code: "USD".to_owned(),
            limit_stroops: 10,
        },
        Tool::Claim => IntentPayload::Claim {
            balance_id: format!("00000000{}", "ab".repeat(32)),
            claimant: f.envelope.source().to_owned(),
            asset: IntentAsset::Native,
            amount_stroops: 10,
        },
        Tool::Pay => IntentPayload::Pay {
            destination: f.envelope.destination().to_owned(),
            asset: IntentAsset::Native,
            amount_stroops: 10,
        },
    }
}

/// The run's commit arguments without the preparation's envelope, process
/// nonce and expiry.
pub(super) fn nonce_free(run: &ClassicRun) -> Value {
    let mut args = run.args.clone();
    for field in ["envelope_xdr", "nonce", "expires_at_unix_ms"] {
        args.as_object_mut().unwrap().remove(field);
    }
    args
}

fn assert_owner_only_pair_refusal(result: &Value, owner_tx_hash: &str, forbidden: &[&str]) {
    assert_eq!(result["ok"], false, "{result}");
    assert_eq!(
        result["error"]["code"], "submission.tx_already_submitted",
        "{result}"
    );
    assert_eq!(
        result["error"]["details"]["tx_hash"], owner_tx_hash,
        "{result}"
    );
    assert!(
        result["error"]["details"].get("envelope_hash").is_none(),
        "pair refusal must omit losing envelope_hash: {result}"
    );
    assert!(
        result["error"]["details"]
            .get("earliest_retry_ms")
            .is_none()
            && result["error"]["details"]["recovery"]
                .get("earliest_retry_ms")
                .is_none(),
        "pair refusal must not derive earliest_retry_ms from losing candidate: {result}"
    );
    assert_eq!(
        result["error"]["details"]["recovery"]["retry_time_unavailable"], "MissingBound",
        "pair refusal must report MissingBound: {result}"
    );
    assert_eq!(
        result["error"]["details"]["recovery"]["next_action"], "TargetedStatus",
        "pair refusal must keep recovery action: {result}"
    );
    let serialized = result.to_string();
    assert!(
        serialized.contains("stellar_transaction_status")
            || serialized.contains("tx status")
            || serialized.contains("reconcile"),
        "pair refusal must keep recovery guidance: {result}"
    );
    for needle in forbidden {
        assert!(
            !serialized.contains(needle),
            "pair refusal leaked losing value {needle}: {result}"
        );
    }
}

fn tx_result_ok_xdr() -> String {
    use stellar_xdr::WriteXdr as _;
    stellar_xdr::TransactionResult {
        fee_charged: 100,
        result: stellar_xdr::TransactionResultResult::TxSuccess(Default::default()),
        ext: stellar_xdr::TransactionResultExt::V0,
    }
    .to_xdr_base64(stellar_xdr::Limits::none())
    .unwrap()
}

fn with_status_rule(mut raw: String) -> String {
    raw.push_str(
        "\n[[rules]]\nmatch = { tool = \"stellar_transaction_status\", chain = \"stellar:mainnet\" }\ncriteria = []\ndecision = \"allow\"\n",
    );
    raw
}

fn set_source_sequence_entries(run: &ClassicRun, seq: i64) {
    use stellar_agent_test_support::xdr_fixtures::{
        account_entry_xdr_with_seq, account_ledger_key_xdr,
    };
    let source = run.f.envelope.source();
    let key = account_ledger_key_xdr(source);
    let mut entries = fixture_entries(&run.f);
    for entry in &mut entries {
        if entry["key"].as_str() == Some(key.as_str()) {
            entry["xdr"] = account_entry_xdr_with_seq(source, 10_000_000_000, 0, seq).into();
        }
    }
    *run.control.entries.lock().unwrap() = Some(entries.clone());
    *run.oracle_control.entries.lock().unwrap() = Some(entries);
}

fn make_timed_barrier(
    parties: usize,
    timeout: std::time::Duration,
) -> std::sync::Arc<dyn Fn() + Send + Sync> {
    use std::sync::{Arc, Condvar, Mutex};
    let state = Arc::new((Mutex::new(0usize), Condvar::new()));
    Arc::new(move || {
        let (lock, cvar) = &*state;
        let mut arrived = lock.lock().unwrap();
        *arrived += 1;
        if *arrived >= parties {
            cvar.notify_all();
        } else {
            let _ = cvar.wait_timeout_while(arrived, timeout, |n| *n < parties);
        }
    })
}

/// A primary endpoint SUCCESS observation leaves every classic MCP mainnet
/// receipt unresolved (`Pending`, `ledger: None`), keeps the operation in
/// `SentOutcomeUnknown` with no checked decision, handles absent-ledger primary
/// responses, and returns `UNKNOWN` from pre-due status.
#[tokio::test]
#[serial_test::serial(keyring)]
#[serial_test::serial(clock)]
#[serial_test::serial]
async fn mcp_primary_success_keeps_receipt_unresolved() {
    use std::sync::atomic::Ordering;
    use stellar_agent_core::profile::receipt::{ReceiptStatus, ReceiptStore};

    for tool in Tool::ALL {
        for envelope in [false, true] {
            for approval in [false, true] {
                let run = match (approval, envelope) {
                    (true, false) => ClassicRun::enforced_approved(tool).await,
                    (true, true) => ClassicRun::enforced_approved_envelope(tool).await,
                    (false, false) => ClassicRun::enforced_allowed(tool).await,
                    (false, true) => ClassicRun::enforced_allowed(tool).await.envelope_route(),
                };
                run.oracle_control
                    .transaction_unknown
                    .store(true, Ordering::SeqCst);
                let result = if envelope {
                    run.commit().await
                } else {
                    run.commit_with(nonce_free(&run)).await
                };
                assert_eq!(
                    result["ok"], true,
                    "{tool:?}/{envelope}/{approval}: {result}"
                );
                let tx_hash = result["data"]["tx_hash"].as_str().unwrap().to_owned();
                assert!(
                    result["data"]["ledger"].as_u64().is_some_and(|l| l > 0),
                    "{tool:?}/{envelope}/{approval}: primary observation ledger returned: {result}"
                );
                assert_eq!(run.seed_reads(), 1);
                assert_eq!(run.control.count("sendTransaction"), 1);

                // Reopen receipt store and verify full unresolved record shape.
                let profile_name = run.f.server.profile_name_for_approval();
                let receipts = ReceiptStore::open(&profile_name).unwrap().all().unwrap();
                assert_eq!(receipts.len(), 1);
                assert_eq!(
                    receipts[0].status,
                    ReceiptStatus::Pending,
                    "primary success is not a checked outcome"
                );
                assert_eq!(receipts[0].ledger, None);
                assert!(receipts[0].submitted);
                assert_eq!(receipts[0].tx_hash, tx_hash);
                assert_eq!(receipts[0].source, run.f.envelope.source());
                assert_eq!(receipts[0].sequence, 2);
                assert!(receipts[0].settlement_decision_id.is_none());
                assert!(receipts[0].unsigned_envelope_sha256.is_some());
                assert!(receipts[0].signed_envelope_sha256.is_some());
                if approval {
                    assert_eq!(
                        receipts[0].approval_nonce.as_deref(),
                        Some(run.entry.approval_nonce.as_str())
                    );
                    let approval_record = ApprovalStatus::new(
                        &run.f.server.window_store,
                        run.f.server.security_profile(),
                    )
                    .find_by_nonce(&run.entry.approval_nonce)
                    .unwrap()
                    .expect("approval record retained");
                    assert_eq!(
                        approval_record.record.state,
                        ApprovalState::Consumed,
                        "{tool:?}/{envelope}/{approval}: approval consumed in window store"
                    );
                }

                // Reopen window store: operation stays SentOutcomeUnknown with 1 attempt and zero checked decisions.
                let op = view(&run);
                assert_eq!(op.state, OperationState::SentOutcomeUnknown);
                assert_eq!(op.attempts, 1);
                let status = OperationStatus::new(
                    &run.f.server.window_store,
                    run.f.server.security_profile(),
                );
                assert!(
                    status.committed_decisions(None).unwrap().is_empty(),
                    "{tool:?}/{envelope}/{approval}: no checked decision on primary SUCCESS"
                );
                let holds = run
                    .f
                    .server
                    .window_store
                    .pending_reservations(run.f.server.security_profile())
                    .unwrap();
                assert!(
                    holds.iter().any(|h| h.tx_hash == tx_hash),
                    "{tool:?}/{envelope}/{approval}: spending/rate hold retained"
                );
            }
        }
    }

    // Absent-ledger primary SUCCESS cell + pre-due status check -> ledger 0 in response,
    // Pending/ledger: None in receipt, UNKNOWN/ledger: null from status.
    {
        let run = ClassicRun::enforced_allowed_with(Tool::Pay, with_status_rule).await;
        run.control
            .transaction_absent_ledger
            .store(true, Ordering::SeqCst);
        run.oracle_control
            .transaction_unknown
            .store(true, Ordering::SeqCst);
        let result = run.commit_with(nonce_free(&run)).await;
        assert_eq!(result["ok"], true, "absent ledger cell: {result}");
        assert_eq!(
            result["data"]["ledger"], 0,
            "absent ledger yields 0: {result}"
        );
        let tx_hash = result["data"]["tx_hash"].as_str().unwrap().to_owned();
        let receipts = ReceiptStore::open(&run.f.server.profile_name_for_approval())
            .unwrap()
            .all()
            .unwrap();
        assert_eq!(receipts.len(), 1);
        assert_eq!(receipts[0].status, ReceiptStatus::Pending);
        assert_eq!(receipts[0].ledger, None);
        assert_eq!(view(&run).state, OperationState::SentOutcomeUnknown);

        let status = wire(
            &run.f
                .server
                .call_stellar_transaction_status(crate::server::StellarTransactionStatusArgs {
                    chain_id: "stellar:mainnet".to_owned(),
                    tx_hash: Some(tx_hash),
                    business_id: None,
                    retry_recovery: false,
                })
                .await
                .unwrap(),
        );
        assert_eq!(status["ok"], true, "{status}");
        assert_eq!(status["data"]["chain_status"], "UNKNOWN", "{status}");
        assert!(status["data"]["ledger"].is_null(), "{status}");
    }
}

/// Across all four classic MCP tools on both envelope and canonical commit
/// routes, preparing a distinct operation B before A submits (with a distinct
/// `max_time`) and committing B while A's pair remains unresolved, or while the
/// receipt store is corrupt or the window lock is held, refuses before signing
/// with zero additional signer reads (and owner-only details naming A's hash on
/// the unresolved-pair refusal).
#[tokio::test]
#[serial_test::serial(keyring)]
#[serial_test::serial(clock)]
#[serial_test::serial]
async fn mcp_unresolved_pair_refuses_before_signing() {
    use std::sync::atomic::Ordering;
    use stellar_agent_core::policy::state_lock::WindowStoreLock;
    use stellar_agent_core::profile::receipt::{ReceiptStatus, ReceiptStore};

    for tool in Tool::ALL {
        for envelope in [false, true] {
            let mut run = ClassicRun::enforced_allowed(tool).await;
            if envelope {
                run = run.envelope_route();
            }
            let base_ms = stellar_agent_core::timefmt::now_unix_ms().unwrap();
            // Policy decisions must stay valid against the pinned authorization clock after restart.
            let _wall = frozen_wallet_clock(base_ms);
            let clock = stellar_agent_network::clock::set_now_ms_for_test(base_ms);

            // Prepare B BEFORE A submits, advancing clock by 5s so B gets a distinct max_time.
            clock.set(base_ms + 5_000);
            run.control
                .clock_secs
                .store((base_ms + 5_000) / 1_000, Ordering::SeqCst);
            run.oracle_control
                .clock_secs
                .store((base_ms + 5_000) / 1_000, Ordering::SeqCst);
            let mut second_prep = tool.prepare_args(&run.f);
            let b_bid = super::common::tests::fresh_business_id();
            second_prep["business_id"] = json!(b_bid);
            second_prep["fee"] = json!("101");
            let prepared_b = wire(&tool.prepare(&run.f.server, &second_prep).await);
            assert_eq!(prepared_b["ok"], true, "{tool:?}/{envelope}: {prepared_b}");
            let b_env_xdr = prepared_b["data"]["envelope_xdr"]
                .as_str()
                .unwrap()
                .to_owned();
            let b_unsigned_hex = stellar_agent_core::hex::encode(
                &stellar_agent_network::operation_entry::unsigned_envelope_sha256(&b_env_xdr),
            );
            let mut second_commit = second_prep.clone();
            if envelope {
                for field in ["envelope_xdr", "nonce", "expires_at_unix_ms"] {
                    second_commit[field] = prepared_b["data"][field].clone();
                }
            }

            // Submit A (primary SUCCESS, oracle NOT_FOUND).
            run.oracle_control
                .transaction_unknown
                .store(true, Ordering::SeqCst);
            let first = if envelope {
                run.commit().await
            } else {
                run.commit_with(nonce_free(&run)).await
            };
            assert_eq!(first["ok"], true, "{tool:?}/{envelope}: {first}");
            let a_tx_hash = first["data"]["tx_hash"].as_str().unwrap().to_owned();
            assert_eq!(run.seed_reads(), 1);
            assert_eq!(run.control.count("sendTransaction"), 1);

            let profile_name = run.f.server.profile_name_for_approval();
            let receipts_before = ReceiptStore::open(&profile_name).unwrap().all().unwrap();
            assert_eq!(receipts_before.len(), 1);
            assert_eq!(receipts_before[0].status, ReceiptStatus::Pending);
            let auths_before = authorizations(&run.f);

            // Restart server to reset in-memory floor and hit the durable pre-sign pair gate directly.
            run.restart().unwrap();
            run.control.clear();
            let refused = wire(
                &tool
                    .commit(&run.f.server, second_commit.clone())
                    .await
                    .unwrap(),
            );
            assert_owner_only_pair_refusal(&refused, &a_tx_hash, &[&b_bid, &b_unsigned_hex]);
            assert_eq!(
                run.seed_reads(),
                1,
                "{tool:?}/{envelope}: losing commit must not read signer"
            );
            assert_eq!(
                run.control.count("sendTransaction"),
                0,
                "{tool:?}/{envelope}: zero B sends"
            );

            // Reopen stores: A intact, B has 0 attempts and no new authorization.
            let receipts_after = ReceiptStore::open(&profile_name).unwrap().all().unwrap();
            assert_eq!(receipts_after, receipts_before);
            assert_eq!(authorizations(&run.f), auths_before);
            let b_view =
                OperationStatus::new(&run.f.server.window_store, run.f.server.security_profile())
                    .view(&BusinessId::parse(&b_bid).unwrap())
                    .unwrap()
                    .unwrap();
            assert_eq!(
                b_view.attempts, 0,
                "{tool:?}/{envelope}: B opened no attempt"
            );

            // Corrupt receipt store refuses before signing with zero additional signer reads.
            let receipt_path = ReceiptStore::open(&profile_name)
                .unwrap()
                .file_path()
                .unwrap();
            let good_receipts = std::fs::read(&receipt_path).unwrap();
            let window_before = std::fs::read(run.f.server.window_store.path()).unwrap();
            std::fs::write(&receipt_path, b"{not valid json").unwrap();
            let corrupt_refused = wire(
                &tool
                    .commit(&run.f.server, second_commit.clone())
                    .await
                    .unwrap(),
            );
            std::fs::write(&receipt_path, &good_receipts).unwrap();
            assert_eq!(
                corrupt_refused["ok"], false,
                "{tool:?}/{envelope}: corrupt receipt store must refuse: {corrupt_refused}"
            );
            assert_eq!(
                run.seed_reads(),
                1,
                "{tool:?}/{envelope}: corrupt receipt refusal must not read signer"
            );
            assert_eq!(
                run.control.count("sendTransaction"),
                0,
                "{tool:?}/{envelope}: zero sends on corrupt receipt"
            );
            assert_eq!(
                std::fs::read(run.f.server.window_store.path()).unwrap(),
                window_before
            );

            // Held window store lock refuses before signing with zero additional signer reads.
            let win_lock = WindowStoreLock::acquire_for(
                run.f.server.window_store.path(),
                &run.f.server.security_profile().policy_window_state_key_id,
            )
            .unwrap();
            let lock_refused = wire(&tool.commit(&run.f.server, second_commit).await.unwrap());
            drop(win_lock);
            assert_eq!(
                lock_refused["ok"], false,
                "{tool:?}/{envelope}: held window lock must refuse: {lock_refused}"
            );
            assert_eq!(
                run.seed_reads(),
                1,
                "{tool:?}/{envelope}: held window lock refusal must not read signer"
            );
            assert_eq!(
                run.control.count("sendTransaction"),
                0,
                "{tool:?}/{envelope}: zero sends on held window lock"
            );
            assert_eq!(
                std::fs::read(run.f.server.window_store.path()).unwrap(),
                window_before
            );
            drop(clock);
        }
    }
}

/// Synchronized concurrent public MCP commits targeting the same `(source,
/// sequence)` admit exactly one signer and one send across canonical-vs-canonical,
/// envelope-vs-canonical, and mixed-verb pairs, with owner-only refusal details.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[serial_test::serial(keyring)]
#[serial_test::serial(clock)]
#[serial_test::serial]
async fn checked_pair_admission_is_atomic_before_signing() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use stellar_agent_core::profile::receipt::ReceiptStore;

    for cell in [
        "canonical_vs_canonical",
        "envelope_vs_canonical",
        "mixed_verb",
    ] {
        let run = match cell {
            "envelope_vs_canonical" => ClassicRun::enforced_allowed(Tool::Pay)
                .await
                .envelope_route(),
            _ => ClassicRun::enforced_allowed(Tool::Pay).await,
        };
        let second_tool = if cell == "mixed_verb" {
            Tool::Claim
        } else {
            Tool::Pay
        };
        let mut second_args = second_tool.prepare_args(&run.f);
        let b_bid = super::common::tests::fresh_business_id();
        second_args["business_id"] = json!(b_bid);
        second_args["fee"] = json!("101");
        let prepared_b = wire(&second_tool.prepare(&run.f.server, &second_args).await);
        assert_eq!(prepared_b["ok"], true, "{cell}: {prepared_b}");

        run.control.clear();
        run.oracle_control.clear();
        run.oracle_control
            .transaction_unknown
            .store(true, Ordering::SeqCst);

        // Synchronize both concurrent commits on their entry `getHealth` check so
        // both race directly into pre-sign pair admission at the same instant.
        let health_arrivals = std::sync::Arc::new(AtomicUsize::new(0));
        let barrier = make_timed_barrier(2, std::time::Duration::from_secs(2));
        let arrivals = std::sync::Arc::clone(&health_arrivals);
        run.control.on_request(move |method| {
            if method == "getHealth" {
                let n = arrivals.fetch_add(1, Ordering::SeqCst) + 1;
                if n <= 2 {
                    barrier();
                }
            }
        });

        let first_args = if cell == "envelope_vs_canonical" {
            run.args.clone()
        } else {
            nonce_free(&run)
        };
        let (first, second) = tokio::join!(
            Tool::Pay.commit(&run.f.server, first_args),
            second_tool.commit(&run.f.server, second_args),
        );
        let results = [wire(&first.unwrap()), wire(&second.unwrap())];
        assert_eq!(
            run.seed_reads(),
            1,
            "{cell}: one pair admits one signer: {results:?}"
        );
        assert_eq!(
            run.control.count("sendTransaction"),
            1,
            "{cell}: one pair sends once: {results:?}"
        );
        let winners: Vec<_> = results.iter().filter(|r| r["ok"] == true).collect();
        let losers: Vec<_> = results.iter().filter(|r| r["ok"] == false).collect();
        assert_eq!(winners.len(), 1, "{cell}: {results:?}");
        assert_eq!(losers.len(), 1, "{cell}: {results:?}");
        let winner_hash = winners[0]["data"]["tx_hash"].as_str().unwrap();
        assert_owner_only_pair_refusal(losers[0], winner_hash, &[]);

        let profile_name = run.f.server.profile_name_for_approval();
        let receipts = ReceiptStore::open(&profile_name).unwrap().all().unwrap();
        assert_eq!(receipts.len(), 1, "{cell}: only winner receipt persisted");
        assert_eq!(receipts[0].tx_hash, winner_hash, "{cell}");
        assert_eq!(
            authorizations(&run.f).len(),
            1,
            "{cell}: only winner authorization persisted"
        );
    }
}

/// Complete public MCP A-to-B counterexample: primary SUCCESS leaves A
/// unresolved; live server B exhausts bounded catch-up and refuses pre-sign;
/// restarted server B2 refuses pre-sign; agreeing inclusion via
/// `stellar_transaction_status` at due time projects A and admits B3; and in a
/// separate fixture paired post-expiry sequence-only evidence unlocks the pair
/// while keeping outcome `UNKNOWN` and spending holds unchanged. A second
/// payment then fills the day's cap, and the prepare call of a third refuses.
#[tokio::test]
#[serial_test::serial(keyring)]
#[serial_test::serial(clock)]
#[serial_test::serial]
async fn mcp_primary_success_sequence_counterexample() {
    use std::sync::atomic::Ordering;
    use stellar_agent_core::profile::receipt::{ReceiptStatus, ReceiptStore};

    // Part 1: full A -> live B -> restart B2 -> agreeing inclusion via status -> B3 succeeds.
    {
        let mut run = ClassicRun::enforced_allowed_with(Tool::Pay, with_status_rule).await;
        run.oracle_control
            .transaction_unknown
            .store(true, Ordering::SeqCst);

        // Step 2: submit A at S+1=2; primary reports SUCCESS, oracle reports NOT_FOUND.
        let first = run.commit_with(nonce_free(&run)).await;
        assert_eq!(first["ok"], true, "{first}");
        let a_tx_hash = first["data"]["tx_hash"].as_str().unwrap().to_owned();
        let a_envelope = run.control.sent()[0].clone();
        assert_eq!(run.seed_reads(), 1);
        assert_eq!(run.control.count("sendTransaction"), 1);

        // Step 3: before maxTime, receipt Pending, op SentOutcomeUnknown, charges held, no checked decision.
        let profile_name = run.f.server.profile_name_for_approval();
        let receipts = ReceiptStore::open(&profile_name).unwrap().all().unwrap();
        assert_eq!(receipts.len(), 1);
        assert_eq!(receipts[0].status, ReceiptStatus::Pending);
        assert_eq!(receipts[0].ledger, None);
        let a_max_time = receipts[0].max_time;
        assert_eq!(view(&run).state, OperationState::SentOutcomeUnknown);
        assert!(
            run.f
                .server
                .window_store
                .pending_reservations(run.f.server.security_profile())
                .unwrap()
                .iter()
                .any(|h| h.tx_hash == a_tx_hash)
        );
        let auths_after_a = authorizations(&run.f);

        // Step 4: live server (NO restart!) B with distinct business_id and fee
        // exercises bounded sequence-floor catch-up exhaustion and refuses pre-sign!
        let mut b_args = Tool::Pay.prepare_args(&run.f);
        let b_bid = super::common::tests::fresh_business_id();
        b_args["business_id"] = json!(b_bid);
        b_args["fee"] = json!("101");
        let b_prep = wire(&Tool::Pay.prepare(&run.f.server, &b_args).await);
        assert_eq!(b_prep["ok"], true, "{b_prep}");
        let b_refused = wire(&Tool::Pay.commit(&run.f.server, b_args).await.unwrap());
        assert_owner_only_pair_refusal(&b_refused, &a_tx_hash, &[&b_bid]);
        assert_eq!(run.seed_reads(), 1, "live B refused before signing");
        assert_eq!(run.control.sent().len(), 1, "live B sent nothing");
        assert_eq!(authorizations(&run.f), auths_after_a);

        // Step 5: restart MCP server -> fresh B2 still refuses pre-sign.
        run.restart().unwrap();
        let mut b2_args = Tool::Pay.prepare_args(&run.f);
        let b2_bid = super::common::tests::fresh_business_id();
        b2_args["business_id"] = json!(b2_bid);
        b2_args["fee"] = json!("102");
        let b2_prep = wire(&Tool::Pay.prepare(&run.f.server, &b2_args).await);
        assert_eq!(b2_prep["ok"], true, "{b2_prep}");
        let b2_refused = wire(
            &Tool::Pay
                .commit(&run.f.server, b2_args.clone())
                .await
                .unwrap(),
        );
        assert_owner_only_pair_refusal(&b2_refused, &a_tx_hash, &[&b2_bid]);
        assert_eq!(run.seed_reads(), 1, "restarted B2 refused before signing");
        assert_eq!(run.control.sent().len(), 1, "restarted B2 sent nothing");

        // Step 6a: real agreeing inclusion through stellar_transaction_status at due time.
        let due_secs = a_max_time + 6;
        let clock = stellar_agent_network::clock::set_now_ms_for_test(due_secs * 1_000);
        run.control.clock_secs.store(due_secs, Ordering::SeqCst);
        run.oracle_control
            .clock_secs
            .store(due_secs, Ordering::SeqCst);
        let agreed = json!({
            "status": "SUCCESS",
            "txHash": a_tx_hash,
            "ledger": 1005,
            "createdAt": (a_max_time - 5).to_string(),
            "envelopeXdr": a_envelope,
            "resultXdr": tx_result_ok_xdr(),
            "latestLedger": 2000,
            "oldestLedger": 1,
        });
        *run.control.transaction_override.lock().unwrap() = Some(agreed.clone());
        *run.oracle_control.transaction_override.lock().unwrap() = Some(agreed);
        let status = wire(
            &run.f
                .server
                .call_stellar_transaction_status(crate::server::StellarTransactionStatusArgs {
                    chain_id: "stellar:mainnet".to_owned(),
                    tx_hash: Some(a_tx_hash.clone()),
                    business_id: None,
                    retry_recovery: false,
                })
                .await
                .unwrap(),
        );
        drop(clock);
        assert_eq!(status["ok"], true, "{status}");
        assert_eq!(status["data"]["chain_status"], "SUCCESS", "{status}");
        assert_eq!(status["data"]["ledger"], 1005, "{status}");
        let projected = ReceiptStore::open(&profile_name).unwrap().all().unwrap();
        assert_eq!(projected[0].status, ReceiptStatus::Success);
        assert_eq!(projected[0].ledger, Some(1005));
        assert!(projected[0].settlement_decision_id.is_some());
        assert_eq!(view(&run).state, OperationState::Succeeded);

        // Fresh independent B3 now succeeds cleanly!
        *run.control.transaction_override.lock().unwrap() = None;
        *run.oracle_control.transaction_override.lock().unwrap() = None;
        run.control.clock_secs.store(0, Ordering::SeqCst);
        run.oracle_control.clock_secs.store(0, Ordering::SeqCst);
        let mut b3_args = Tool::Pay.prepare_args(&run.f);
        b3_args["business_id"] = json!(super::common::tests::fresh_business_id());
        b3_args["fee"] = json!("103");
        let b3_prep = wire(&Tool::Pay.prepare(&run.f.server, &b3_args).await);
        assert_eq!(b3_prep["ok"], true, "{b3_prep}");
        let b3_ok = wire(&Tool::Pay.commit(&run.f.server, b3_args).await.unwrap());
        assert_eq!(b3_ok["ok"], true, "{b3_ok}");
        assert_eq!(run.seed_reads(), 2);
        assert_eq!(run.control.sent().len(), 2);
        check_resigned_payments(&mut run, b2_args).await;
    }

    // Part 2 (Step 6b): separate fixture where paired post-expiry sequence-only
    // evidence frees the pair while outcome stays UNKNOWN and holds remain!
    {
        let run = ClassicRun::enforced_allowed_with(Tool::Pay, |raw| {
            // The day's cap covers exactly two payments of 10 stroops; the rate
            // limit of 10 calls does not bind.
            let capped = raw.replace("max_stroops = \"200\"", "max_stroops = \"20\"");
            assert_ne!(capped, raw, "the payment rules carry the day's cap");
            with_status_rule(capped)
        })
        .await;
        run.oracle_control
            .transaction_unknown
            .store(true, Ordering::SeqCst);

        let first = run.commit_with(nonce_free(&run)).await;
        assert_eq!(first["ok"], true, "{first}");
        let a_tx_hash = first["data"]["tx_hash"].as_str().unwrap().to_owned();
        let profile_name = run.f.server.profile_name_for_approval();
        let a_max_time = ReceiptStore::open(&profile_name).unwrap().all().unwrap()[0].max_time;

        // Trigger paired post-expiry sequence-only release: account sequence already 2
        // so NotIncluded via account sequence is NOT proved, only sequence-only release!
        let post_secs = a_max_time + 20;
        let clock = stellar_agent_network::clock::set_now_ms_for_test(post_secs * 1_000);
        run.control.clock_secs.store(post_secs, Ordering::SeqCst);
        run.oracle_control
            .clock_secs
            .store(post_secs, Ordering::SeqCst);
        run.control
            .transaction_unknown
            .store(true, Ordering::SeqCst);
        run.control.ledger_history.store(true, Ordering::SeqCst);
        run.oracle_control
            .ledger_history
            .store(true, Ordering::SeqCst);
        set_source_sequence_entries(&run, 2);

        let status = wire(
            &run.f
                .server
                .call_stellar_transaction_status(crate::server::StellarTransactionStatusArgs {
                    chain_id: "stellar:mainnet".to_owned(),
                    tx_hash: Some(a_tx_hash.clone()),
                    business_id: None,
                    retry_recovery: false,
                })
                .await
                .unwrap(),
        );
        drop(clock);
        assert_eq!(status["ok"], true, "{status}");
        assert_eq!(status["data"]["chain_status"], "UNKNOWN", "{status}");
        assert_eq!(view(&run).state, OperationState::SentOutcomeUnknown);
        assert!(
            run.f
                .server
                .window_store
                .pending_reservations(run.f.server.security_profile())
                .unwrap()
                .iter()
                .any(|h| h.tx_hash == a_tx_hash),
            "sequence-only release must keep spending holds unchanged"
        );

        // Restore source sequence S=1 and normal primary responses -> fresh B at S+1=2 succeeds!
        run.control.clock_secs.store(0, Ordering::SeqCst);
        run.oracle_control.clock_secs.store(0, Ordering::SeqCst);
        run.control
            .transaction_unknown
            .store(false, Ordering::SeqCst);
        run.control.ledger_history.store(false, Ordering::SeqCst);
        run.oracle_control
            .ledger_history
            .store(false, Ordering::SeqCst);
        set_source_sequence_entries(&run, 1);

        let mut b_args = Tool::Pay.prepare_args(&run.f);
        b_args["business_id"] = json!(super::common::tests::fresh_business_id());
        b_args["fee"] = json!("104");
        let b_prep = wire(&Tool::Pay.prepare(&run.f.server, &b_args).await);
        assert_eq!(b_prep["ok"], true, "{b_prep}");
        let b_ok = wire(&Tool::Pay.commit(&run.f.server, b_args).await.unwrap());
        assert_eq!(b_ok["ok"], true, "{b_ok}");
        assert_eq!(run.seed_reads(), 2);
        assert_eq!(run.control.sent().len(), 2);

        // The release proves only that A's sequence is free. A can still have
        // applied, so its amount must keep counting beside B's.
        assert_eq!(view(&run).state, OperationState::SentOutcomeUnknown);
        let holds = run
            .f
            .server
            .window_store
            .pending_reservations(run.f.server.security_profile())
            .unwrap();
        assert_eq!(holds.len(), 2, "{holds:?}");
        let c_args = Tool::Pay.prepare_args(&run.f);
        let c_prep = wire(&Tool::Pay.prepare(&run.f.server, &c_args).await);
        assert_eq!(c_prep["ok"], false, "{c_prep}");
        assert_eq!(
            c_prep["error"]["code"], "policy.deny.per_period_cap_exceeded",
            "{c_prep}"
        );
        assert_eq!(run.seed_reads(), 2);
        assert_eq!(run.control.sent().len(), 2);
    }
}

/// Public restart test for crash recovery of an exposed `Sending` attempt:
/// interrupts a public MCP commit immediately when `sendTransaction` arrives
/// (after receipt and exposure are durably persisted, before the outcome
/// callback can run), restarts the server, and asserts recovery to
/// `SentOutcomeUnknown`, retained pair exclusion and budget holds, zero second
/// signer calls, and clean settlement at due time.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[serial_test::serial(keyring)]
#[serial_test::serial(clock)]
#[serial_test::serial]
async fn mcp_exposed_sending_crash_recovers_after_restart_without_second_signer() {
    use std::sync::atomic::Ordering;
    use stellar_agent_core::profile::receipt::{ReceiptStatus, ReceiptStore};
    use stellar_agent_test_support::signed_envelope::{
        MAINNET_PASSPHRASE, envelope_hash, transaction_hash_hex,
    };
    use stellar_agent_test_support::timing::wait_until;

    for tool in Tool::ALL {
        let mut run = ClassicRun::enforced_allowed_with(tool, with_status_rule).await;
        run.oracle_control
            .transaction_unknown
            .store(true, Ordering::SeqCst);

        let (arrived_tx, arrived_rx) = tokio::sync::oneshot::channel::<()>();
        let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();
        let arrived_slot = std::sync::Arc::new(std::sync::Mutex::new(Some(arrived_tx)));
        let release_slot = std::sync::Arc::new(std::sync::Mutex::new(Some(release_rx)));
        let arrived_hook = std::sync::Arc::clone(&arrived_slot);
        let release_hook = std::sync::Arc::clone(&release_slot);
        run.control.on_request(move |method| {
            if method == "sendTransaction" {
                if let Some(tx) = arrived_hook.lock().unwrap().take() {
                    let _ = tx.send(());
                }
                if let Some(rx) = release_hook.lock().unwrap().take() {
                    let _ = rx.recv_timeout(std::time::Duration::from_secs(2));
                }
            }
        });

        let commit_args = nonce_free(&run);
        tokio::select! {
            biased;
            _ = arrived_rx => {
                // Dropped the in-flight commit right after receipt + exposure were
                // persisted and before the outcome callback could execute.
            }
            _ = tool.commit(&run.f.server, commit_args.clone()) => {
                panic!("commit should have crashed before the outcome callback");
            }
        }
        let _ = release_tx.send(());
        // The double records the envelope only after the released hook returns,
        // so the test waits for that record, takes the envelope, and then clears.
        wait_until("the released sendTransaction records its envelope", || {
            !run.control.sent().is_empty()
        })
        .await;
        let sent = run.control.sent();
        assert_eq!(sent.len(), 1, "the crashed commit sent once");
        let a_envelope = sent[0].clone();
        run.control.clear();

        let profile_name = run.f.server.profile_name_for_approval();
        let a_tx_hash = transaction_hash_hex(&a_envelope, MAINNET_PASSPHRASE);
        let digest = envelope_hash(&a_envelope);
        let reopen = || {
            let receipts = ReceiptStore::open(&profile_name).unwrap().all().unwrap();
            assert_eq!(receipts.len(), 1);
            let receipt = receipts.into_iter().next().unwrap();
            assert_eq!(receipt.tx_hash, a_tx_hash);
            assert_eq!(receipt.envelope_hash, digest);
            receipt
        };
        let initial = reopen();
        assert_eq!(initial.status, ReceiptStatus::Pending);
        let a_max_time =
            stellar_agent_network::operation_entry::envelope_max_time(&a_envelope).unwrap();
        assert_eq!(initial.max_time, a_max_time);
        let stored = stored_record(&run);
        let attempts = stored["attempts"].as_array().unwrap();
        assert_eq!(attempts.len(), 1);
        let exposure = &attempts[0]["exposure"]["identity"]["classic"];
        assert_eq!(exposure["tx_hash"], a_tx_hash);
        assert_eq!(exposure["max_time"], a_max_time);
        assert_eq!(
            view(&run).state,
            OperationState::Sending,
            "crashed exposed attempt starts in Sending before recovery"
        );
        assert_eq!(run.seed_reads(), 1);

        // Restart server and run targeted status recovery before due time.
        run.restart().unwrap();
        let status = transaction_status(&run, &a_tx_hash).await;
        assert_eq!(status["ok"], true, "{status}");
        assert_eq!(status["data"]["chain_status"], "UNKNOWN", "{status}");
        assert!(status["data"]["ledger"].is_null(), "{status}");
        let early = reopen();
        assert_eq!(early.status, ReceiptStatus::Pending);
        assert_eq!(early.ledger, None);
        assert_eq!(
            view(&run).state,
            OperationState::SentOutcomeUnknown,
            "crash recovery must move exposed Sending to SentOutcomeUnknown"
        );
        assert!(
            run.f
                .server
                .window_store
                .pending_reservations(run.f.server.security_profile())
                .unwrap()
                .iter()
                .any(|h| h.tx_hash == a_tx_hash && h.id == digest),
            "budget holds must remain until finality is proved"
        );

        let replay_a = wire(&tool.commit(&run.f.server, commit_args).await.unwrap());
        assert_eq!(replay_a["ok"], true, "{replay_a}");
        assert_eq!(replay_a["data"]["status"], "replayed", "{replay_a}");
        assert_eq!(
            replay_a["data"]["operation"]["state"], "sent_outcome_unknown",
            "{replay_a}"
        );
        assert_eq!(run.seed_reads(), 1, "replay must not run a second signer");

        if matches!(tool, Tool::Pay) {
            // A competing payment at the same (source, sequence) must fail before signing.
            let mut b_args = Tool::Pay.prepare_args(&run.f);
            let b_bid = super::common::tests::fresh_business_id();
            b_args["business_id"] = json!(b_bid);
            b_args["fee"] = json!("101");
            let b_prep = wire(&Tool::Pay.prepare(&run.f.server, &b_args).await);
            assert_eq!(b_prep["ok"], true, "{b_prep}");
            let b_refused = wire(&Tool::Pay.commit(&run.f.server, b_args).await.unwrap());
            assert_owner_only_pair_refusal(&b_refused, &a_tx_hash, &[&b_bid]);
        }

        let due_secs = a_max_time + 6;
        let clock = stellar_agent_network::clock::set_now_ms_for_test(due_secs * 1_000);
        run.control.clock_secs.store(due_secs, Ordering::SeqCst);
        run.oracle_control
            .clock_secs
            .store(due_secs, Ordering::SeqCst);
        let agreed = json!({
            "status": "SUCCESS",
            "txHash": a_tx_hash,
            "ledger": 1005,
            "createdAt": (a_max_time - 5).to_string(),
            "envelopeXdr": a_envelope,
            "resultXdr": tx_result_ok_xdr(),
            "latestLedger": 2000,
            "oldestLedger": 1,
        });
        *run.control.transaction_override.lock().unwrap() = Some(agreed.clone());
        *run.oracle_control.transaction_override.lock().unwrap() = Some(agreed);
        let settled = transaction_status(&run, &a_tx_hash).await;
        assert_eq!(settled["ok"], true, "{settled}");
        assert_eq!(settled["data"]["chain_status"], "SUCCESS", "{settled}");
        assert_eq!(settled["data"]["ledger"], 1005, "{settled}");
        assert_eq!(view(&run).state, OperationState::Succeeded);
        let projected = reopen();
        assert_eq!(projected.status, ReceiptStatus::Success);
        assert_eq!(projected.ledger, Some(1005));
        assert!(
            run.f
                .server
                .window_store
                .pending_reservations(run.f.server.security_profile())
                .unwrap()
                .is_empty()
        );
        assert_eq!(run.seed_reads(), 1);
        assert!(run.control.sent().is_empty());
        assert!(run.oracle_control.sent().is_empty());
        drop(clock);
    }
}

fn claim_amount_entries(run: &ClassicRun, amount: i64) -> Vec<Value> {
    use stellar_xdr::{LedgerEntryData, Limits, ReadXdr as _, WriteXdr as _};
    fixture_entries(&run.f)
        .into_iter()
        .map(|mut entry| {
            let mut data =
                LedgerEntryData::from_xdr_base64(entry["xdr"].as_str().unwrap(), Limits::none())
                    .unwrap();
            if let LedgerEntryData::ClaimableBalance(balance) = &mut data {
                balance.amount = amount;
                entry["xdr"] = json!(data.to_xdr_base64(Limits::none()).unwrap());
            }
            entry
        })
        .collect()
}

#[tokio::test]
#[serial_test::serial(keyring)]
#[serial_test::serial(clock)]
#[serial_test::serial]
async fn mcp_claim_prepare_equivocation_never_offers_consent_or_signs() {
    let run = ClassicRun::new(Tool::Claim).await;
    let balance = |amount| {
        use stellar_xdr::{LedgerEntryData, Limits, ReadXdr as _};
        claim_amount_entries(&run, amount)
            .into_iter()
            .find(|entry| {
                matches!(
                    LedgerEntryData::from_xdr_base64(
                        entry["xdr"].as_str().unwrap(),
                        Limits::none()
                    ),
                    Ok(LedgerEntryData::ClaimableBalance(_))
                )
            })
            .unwrap()
    };
    *run.control.claim_answers.lock().unwrap() = [balance(20), balance(10), balance(20)].into();
    run.control.claim_trace.lock().unwrap().clear();
    let mut args = Tool::Claim.prepare_args(&run.f);
    args["business_id"] = json!("claim-equivocation-fresh");
    let signs = stellar_agent_network::signing::envelope_signing::sign_requests_on_this_thread();
    let prepared = wire(&Tool::Claim.prepare(&run.f.server, &args).await);
    let mut commit = nonce_free(&run);
    commit["business_id"] = args["business_id"].clone();
    // Let an unfixed preparation reach signing with valid consent of its own record.
    if let Some(nonce) = prepared["data"]["approval"]["approval_nonce"].as_str() {
        let entry = super::common::tests::mainnet::stored_approval(&run.f, nonce).unwrap();
        commit["approval_nonce"] = json!(nonce);
        run.f.attest(&entry);
    }
    let committed = wire(&Tool::Claim.commit(&run.f.server, commit).await.unwrap());
    assert_eq!(
        stellar_agent_network::signing::envelope_signing::sign_requests_on_this_thread(),
        signs,
        "no signature across prepare/commit; prepare {prepared}; commit {committed}; balance reads {:?}",
        run.control.claim_trace.lock().unwrap()
    );
    assert_eq!(
        prepared["error"]["code"], "simulation.divergence",
        "{prepared}"
    );
    assert!(prepared["data"]["approval"].is_null());
    assert_eq!(committed["ok"], false, "{committed}");
    assert_eq!(*run.control.claim_trace.lock().unwrap(), vec![balance(20)]);
    assert!(run.control.sent().is_empty());
    assert!(
        OperationStatus::new(&run.f.server.window_store, run.f.server.security_profile())
            .view(&BusinessId::parse("claim-equivocation-fresh").unwrap())
            .unwrap()
            .is_none()
    );
}

#[tokio::test]
#[serial_test::serial(keyring)]
#[serial_test::serial(clock)]
#[serial_test::serial]
async fn claim_witness_binding_preserves_policy_and_consent() {
    for required in [false, true] {
        for changed in [false, true] {
            let run = if required {
                ClassicRun::new(Tool::Claim).await
            } else {
                ClassicRun::allowed(Tool::Claim).await
            };
            let entries = claim_amount_entries(&run, if changed { 20 } else { 10 });
            *run.control.entries.lock().unwrap() = Some(entries.clone());
            *run.oracle_control.entries.lock().unwrap() = Some(entries);
            let before = view(&run);
            let signs =
                stellar_agent_network::signing::envelope_signing::sign_requests_on_this_thread();
            let result = wire(
                &Tool::Claim
                    .commit(&run.f.server, nonce_free(&run))
                    .await
                    .unwrap(),
            );
            if changed {
                assert_eq!(result["error"]["code"], "simulation.divergence", "{result}");
                assert_eq!(view(&run).intent_digest, before.intent_digest);
                assert_eq!(view(&run).state, before.state);
                assert_eq!(
                    stellar_agent_network::signing::envelope_signing::sign_requests_on_this_thread(
                    ),
                    signs
                );
                assert!(run.control.sent().is_empty());
            } else {
                assert_eq!(result["ok"], true, "{result}");
                assert_eq!(run.control.sent().len(), 1);
                assert_eq!(
                    stellar_agent_network::signing::envelope_signing::sign_requests_on_this_thread(
                    ),
                    signs + 1
                );
            }
            if !required {
                assert!(run.prepared["approval"].is_null());
            }
        }
    }
}

/// Each canonical preparation stores the full lasting intent and, under an
/// approval requirement, opens one intent-digest record of that intent over
/// an intent-digest inbox entry; a retry keeps the one operation and
/// approval. Under `Allow` no approval record opens.
#[tokio::test]
#[serial_test::serial(keyring)]
#[serial_test::serial(clock)]
#[serial_test::serial]
async fn mcp_four_classics_prepare_canonical_records() {
    for tool in Tool::ALL {
        let run = ClassicRun::new(tool).await;
        assert_eq!(
            run.entry.subject_kind,
            SubjectKind::IntentDigest,
            "{tool:?}"
        );
        let operation = view(&run);
        let intent = stored_intent(&run.f.server, &run.args);
        assert_eq!(
            *intent.payload(),
            expected_payload(tool, &run.f),
            "{tool:?}"
        );
        let record =
            ApprovalStatus::new(&run.f.server.window_store, run.f.server.security_profile())
                .find_by_operation(operation.operation_id)
                .unwrap()
                .expect("an approval requirement opens the record")
                .record;
        assert_approval_binds_intent(
            &operation,
            &intent,
            &record,
            tool.approved_kind(),
            &run.entry.approval_nonce,
            &format!("{tool:?}"),
        );

        let mut retry = tool.prepare_args(&run.f);
        retry["business_id"] = run.args["business_id"].clone();
        let retried =
            super::common::tests::mainnet::wire(&tool.prepare(&run.f.server, &retry).await);
        assert_eq!(retried["ok"], true, "{tool:?}: {retried}");
        assert_eq!(
            view(&run).operation_id,
            operation.operation_id,
            "{tool:?}: a retry keeps the operation"
        );
        assert_eq!(
            ApprovalStatus::new(&run.f.server.window_store, run.f.server.security_profile())
                .find_by_operation(operation.operation_id)
                .unwrap()
                .unwrap()
                .record
                .nonce,
            run.entry.approval_nonce,
            "{tool:?}: a retry keeps the approval"
        );

        let allowed = ClassicRun::allowed(tool).await;
        let operation = view(&allowed);
        assert_eq!(operation.slot_kind, SlotKind::Canonical, "{tool:?} allow");
        assert!(
            ApprovalStatus::new(
                &allowed.f.server.window_store,
                allowed.f.server.security_profile(),
            )
            .find_by_operation(operation.operation_id)
            .unwrap()
            .is_none(),
            "{tool:?}: Allow opens no approval record"
        );
    }
}

/// A canonical commit pays the fee per operation of the envelope its
/// preparation stored: a payment, create-account and trustline prepared at
/// 200 stroops send 200.
#[tokio::test]
#[serial_test::serial(keyring)]
#[serial_test::serial(clock)]
#[serial_test::serial]
async fn a_canonical_commit_pays_the_prepared_fee() {
    for tool in [Tool::Pay, Tool::CreateAccount, Tool::Trustline] {
        let run =
            ClassicRun::with(tool, |raw| raw, |_| {}, |args| args["fee"] = json!("200")).await;
        assert_eq!(
            sent_transaction(run.args["envelope_xdr"].as_str().unwrap()).fee,
            200,
            "{tool:?}: the prepared envelope"
        );
        let result = run.commit_with(nonce_free(&run)).await;
        assert_eq!(result["ok"], true, "{tool:?}: {result}");
        let sent = run.control.sent();
        assert_eq!(sent.len(), 1, "{tool:?}");
        assert_eq!(
            sent_transaction(&sent[0]).fee,
            200,
            "{tool:?}: the sent envelope"
        );
    }
}

/// A canonical claim commit pays the fee per operation of the envelope its
/// record stores. The seeded intent and envelope carry 200 stroops, above
/// the fixture's default. The commit takes a fresh sequence and sends 200.
#[tokio::test]
#[serial_test::serial(keyring)]
#[serial_test::serial(clock)]
#[serial_test::serial]
async fn a_canonical_claim_commit_pays_the_prepared_fee() {
    use stellar_agent_core::audit_log::PolicyDecision;
    use stellar_agent_network::fees::ClassicFeeChoice;
    use stellar_agent_network::operation_entry::{IntentBaseFacts, Preparation};
    use stellar_agent_network::policy_state::{OperationKind, OperationTool};
    let run = ClassicRun::allowed(Tool::Claim).await;
    let server = &run.f.server;
    let selected = sent_transaction(run.args["envelope_xdr"].as_str().unwrap()).fee;
    assert_ne!(selected, 200, "the preparation selects another fee");
    let prepared = stored_intent(&run.f.server, &run.args);
    let intent = stellar_agent_network::operation_entry::classic_intent(
        IntentBaseFacts::new(
            server.security_profile(),
            prepared.base().source(),
            server.current_protected_policy().unwrap(),
            ClassicFeeChoice::Explicit(200),
            prepared.base().memo().clone(),
        ),
        prepared.payload().clone(),
    )
    .unwrap();
    let id = BusinessId::parse("claim-prepared-fee").unwrap();
    let operation = server
        .prepare_entry(
            id.clone(),
            Preparation::Canonical {
                intent: Box::new(intent.clone()),
                decision: PolicyDecision::Allow,
                rule_ttl_ms: Some(300_000),
            },
        )
        .unwrap();
    let envelope = stellar_agent_network::operation_entry::intent_envelope(
        &intent,
        server.context.network_passphrase(),
        2,
        200,
        stellar_agent_core::timefmt::now_unix_ms().unwrap() / 1000 + 120,
    )
    .unwrap();
    server
        .prepared_envelope(
            Some(&operation),
            OperationTool::StellarClaim,
            OperationKind::Claim,
            envelope,
        )
        .unwrap();
    let mut args = nonce_free(&run);
    args["business_id"] = json!(id.as_str());
    let result = run.commit_with(args).await;
    assert_eq!(result["ok"], true, "{result}");
    let sent = run.control.sent();
    assert_eq!(sent.len(), 1);
    let sent = sent_transaction(&sent[0]);
    assert_eq!(sent.fee, 200, "the sent envelope pays the stored fee");
    assert_eq!(
        sent.seq_num.0,
        sent_transaction(run.args["envelope_xdr"].as_str().unwrap())
            .seq_num
            .0,
        "the rebuild takes the source's next sequence, not the stored one"
    );
}

/// Stores a creation of `starting_balance` stroops under `id`, whose intent
/// bounds the fee at `bound` stroops and whose envelope pays 100. Returns the
/// nonce-free commit arguments with that id.
fn seeded_creation(run: &ClassicRun, id: &BusinessId, bound: u32, starting_balance: i64) -> Value {
    use stellar_agent_core::audit_log::PolicyDecision;
    use stellar_agent_network::fees::ClassicFeeChoice;
    use stellar_agent_network::operation_entry::{IntentBaseFacts, Preparation};
    use stellar_agent_network::policy_state::{OperationKind, OperationTool};
    let server = &run.f.server;
    let prepared = stored_intent(&run.f.server, &run.args);
    let intent = stellar_agent_network::operation_entry::classic_intent(
        IntentBaseFacts::new(
            server.security_profile(),
            prepared.base().source(),
            server.current_protected_policy().unwrap(),
            ClassicFeeChoice::Explicit(bound),
            prepared.base().memo().clone(),
        ),
        stellar_agent_network::payment::creation_payload(
            run.f.envelope.destination(),
            stellar_agent_core::StellarAmount::from_stroops(starting_balance),
        ),
    )
    .unwrap();
    let operation = server
        .prepare_entry(
            id.clone(),
            Preparation::Canonical {
                intent: Box::new(intent.clone()),
                decision: PolicyDecision::Allow,
                rule_ttl_ms: Some(300_000),
            },
        )
        .unwrap();
    let envelope = stellar_agent_network::operation_entry::intent_envelope(
        &intent,
        server.context.network_passphrase(),
        2,
        100,
        stellar_agent_core::timefmt::now_unix_ms().unwrap() / 1000 + 120,
    )
    .unwrap();
    server
        .prepared_envelope(
            Some(&operation),
            OperationTool::StellarCreateAccount,
            OperationKind::CreateAccount,
            envelope,
        )
        .unwrap();
    let mut args = nonce_free(run);
    args["business_id"] = json!(id.as_str());
    args
}

/// A stored creation below two base reserves still commits: the commit
/// rebuilds the stored terms and leaves the minimum to the ledger. A
/// preparation under its id refuses.
#[tokio::test]
#[serial_test::serial(keyring)]
#[serial_test::serial(clock)]
#[serial_test::serial]
async fn a_stored_creation_below_the_minimum_commits_and_is_not_prepared_again() {
    let run = ClassicRun::allowed(Tool::CreateAccount).await;
    let id = BusinessId::parse("below-the-minimum").unwrap();
    let mut args = seeded_creation(&run, &id, 100, 5_000_000);
    args["starting_balance"] = json!("0.5 XLM");

    let mut prepare = run.tool.prepare_args(&run.f);
    for field in ["business_id", "starting_balance"] {
        prepare[field] = args[field].clone();
    }
    let refused = wire(&run.tool.prepare(&run.f.server, &prepare).await);
    assert_eq!(
        refused["error"]["code"], "validation.starting_balance_below_reserve",
        "{refused}"
    );

    let result = run.commit_with(args).await;
    assert_eq!(result["ok"], true, "{result}");
    let sent = run.control.sent();
    assert_eq!(sent.len(), 1);
    let stellar_xdr::OperationBody::CreateAccount(creation) =
        &sent_transaction(&sent[0]).operations[0].body
    else {
        panic!("an account creation")
    };
    assert_eq!(creation.starting_balance, 5_000_000);
}

/// The rebuild's fee refusal on the commit route names the prepared envelope
/// as the fee's source. The record is seeded: its intent bounds the fee at 99
/// stroops and its envelope pays 100, within the current caps, so the
/// commit's own fee check passes and the rebuild refuses. Nothing is minted
/// or sent and no attempt begins.
#[tokio::test]
#[serial_test::serial(keyring)]
#[serial_test::serial(clock)]
#[serial_test::serial]
async fn the_rebuilt_fee_refusal_names_the_prepared_envelope() {
    use stellar_agent_core::error::{DerivedFee, FeeBound, FeeSource, ValidationError};
    let run = ClassicRun::allowed(Tool::CreateAccount).await;
    let id = BusinessId::parse("rebuilt-fee-source").unwrap();
    let args = seeded_creation(&run, &id, 99, 10_000_000);
    let refused = run.commit_with(args).await;
    assert_eq!(
        refused["error"]["code"], "fees.percentile_exceeds_cap",
        "{refused}"
    );
    let source = FeeSource::Envelope;
    let text = ValidationError::FeeAboveCap {
        per_op: DerivedFee::new(100, &source),
        cap: 99,
        bound: FeeBound::ApprovedRequest,
        fee_source: source,
    }
    .to_string();
    assert!(
        refused["error"]["message"]
            .as_str()
            .unwrap()
            .contains(&text),
        "{text}: {refused}"
    );
    assert_eq!(run.control.count("sendTransaction"), 0);
    assert!(authorizations(&run.f).is_empty(), "nothing is minted");
    let server = &run.f.server;
    let view = OperationStatus::new(&server.window_store, server.security_profile())
        .view(&id)
        .unwrap()
        .unwrap();
    assert_eq!(view.attempts, 0, "no attempt begins");
}

/// The fixture's ledger entries with the source account's sequence set to
/// `sequence`.
fn entries_with_source_sequence(f: &Fixture, sequence: i64) -> Vec<Value> {
    use stellar_xdr::{LedgerEntryData, Limits, ReadXdr as _, SequenceNumber, WriteXdr as _};
    let source = f.envelope.source().to_owned();
    fixture_entries(f)
        .into_iter()
        .map(|mut entry| {
            if let Ok(LedgerEntryData::Account(mut account)) =
                LedgerEntryData::from_xdr_base64(entry["xdr"].as_str().unwrap(), Limits::none())
                && account.account_id.to_string() == source
            {
                account.seq_num = SequenceNumber(sequence);
                entry["xdr"] = json!(
                    LedgerEntryData::Account(account)
                        .to_xdr_base64(Limits::none())
                        .unwrap()
                );
            }
            entry
        })
        .collect()
}

/// Two canonical commits of one source in a row: the second reads the
/// source once the endpoint shows the sequence the first consumed, so it
/// sends the next sequence. The double answers the first account read of
/// the second commit with the sequence before the first commit and every
/// later read with the advanced one.
#[tokio::test]
#[serial_test::serial(keyring)]
#[serial_test::serial(clock)]
#[serial_test::serial]
async fn consecutive_canonical_commits_wait_for_the_sequence_floor() {
    let run = ClassicRun::new(Tool::CreateAccount).await;
    let (second, _) = run.prepare_again().await;
    let first = run.commit_with(nonce_free(&run)).await;
    assert_eq!(first["ok"], true, "{first}");
    let consumed = sent_transaction(&run.control.sent()[0]).seq_num.0;

    let advanced = entries_with_source_sequence(&run.f, consumed);
    let reads = std::sync::Arc::new(std::sync::atomic::AtomicU32::new(0));
    let (primary, oracle) = (run.control.clone(), run.oracle_control.clone());
    run.control.on_request(move |method| {
        if method == "getLedgerEntries"
            && reads.fetch_add(1, std::sync::atomic::Ordering::SeqCst) == 1
        {
            *primary.entries.lock().unwrap() = Some(advanced.clone());
            *oracle.entries.lock().unwrap() = Some(advanced.clone());
        }
    });
    let mut args = second;
    for field in ["envelope_xdr", "nonce", "expires_at_unix_ms"] {
        args.as_object_mut().unwrap().remove(field);
    }
    let result = run.commit_with(args).await;
    assert_eq!(result["ok"], true, "{result}");
    let sent = run.control.sent();
    assert_eq!(sent.len(), 1);
    assert_eq!(
        sent_transaction(&sent[0]).seq_num.0,
        consumed + 1,
        "the second commit takes the next sequence"
    );
}

/// A canonical commit 200 seconds after its preparation, past the prepared
/// envelope's 120-second deadline, signs under both authorities. The source
/// sequence rose by five in the ledger since the preparation; the sent
/// envelope takes the next one, and its deadline is 120 seconds after the
/// moved mainnet clock. Its operations are the operations the stored intent
/// builds.
#[tokio::test]
#[serial_test::serial(keyring)]
#[serial_test::serial(clock)]
#[serial_test::serial]
async fn a_late_canonical_commit_takes_a_fresh_sequence_and_deadline() {
    use std::sync::atomic::Ordering;
    for tool in Tool::ALL {
        for required in [true, false] {
            let context = format!("{tool:?} approval required {required}");
            let run = if required {
                ClassicRun::new(tool).await
            } else {
                ClassicRun::allowed(tool).await
            };
            let prepared = sent_transaction(run.args["envelope_xdr"].as_str().unwrap());
            let stellar_xdr::Preconditions::Time(bounds) = &prepared.cond else {
                panic!("{context}: the prepared envelope carries time bounds")
            };
            let prepared_end = bounds.max_time.0;
            let intent_operations = sent_transaction(
                &stellar_agent_network::operation_entry::intent_envelope(
                    &stored_intent(&run.f.server, &run.args),
                    run.f.server.context.network_passphrase(),
                    1,
                    100,
                    1,
                )
                .unwrap(),
            )
            .operations
            .to_vec();
            let raised = prepared.seq_num.0 + 4;
            let entries = entries_with_source_sequence(&run.f, raised);
            *run.control.entries.lock().unwrap() = Some(entries.clone());
            *run.oracle_control.entries.lock().unwrap() = Some(entries);

            let system_secs = stellar_agent_core::timefmt::now_unix_ms().unwrap() / 1_000;
            let now_secs = system_secs + 200;
            let _clock = stellar_agent_network::clock::set_now_ms_for_test(now_secs * 1_000);
            for control in [&run.control, &run.oracle_control] {
                control.health_lead_secs.store(200, Ordering::SeqCst);
            }
            let result = run.commit_with(nonce_free(&run)).await;
            assert_eq!(result["ok"], true, "{context}: {result}");
            let sent = run.control.sent();
            assert_eq!(sent.len(), 1, "{context}");
            let sent = sent_transaction(&sent[0]);
            assert_eq!(sent.seq_num.0, raised + 1, "{context}: the fresh sequence");
            let stellar_xdr::Preconditions::Time(bounds) = &sent.cond else {
                panic!("{context}: the sent envelope carries time bounds")
            };
            assert_eq!(
                bounds.max_time.0,
                now_secs + 120,
                "{context}: the fresh deadline"
            );
            assert!(bounds.max_time.0 > prepared_end + 120, "{context}");
            assert_eq!(
                sent.operations.to_vec(),
                intent_operations,
                "{context}: the signed operations are the stored intent's"
            );
        }
    }
}

/// One `stellar_transaction_status` call of `tx_hash` on the run's server.
async fn transaction_status(run: &ClassicRun, tx_hash: &str) -> Value {
    let status = run
        .f
        .server
        .call_stellar_transaction_status(crate::server::StellarTransactionStatusArgs {
            chain_id: "stellar:mainnet".to_owned(),
            tx_hash: Some(tx_hash.to_owned()),
            business_id: None,
            retry_recovery: false,
        })
        .await
        .unwrap();
    super::common::tests::mainnet::wire(&status)
}

/// A canonical commit leaves its inbox tombstone owed after the send, and a
/// status call while the operation is neither terminal nor past its
/// execution expiry keeps it owed, so a successor attempt can still use the
/// consent. Once the mainnet clock passes that expiry, the status call
/// writes the tombstone: the inbox approval is spent on the sent
/// transaction's hash.
#[tokio::test]
#[serial_test::serial(keyring)]
#[serial_test::serial(clock)]
#[serial_test::serial]
async fn the_status_call_writes_the_owed_tombstone() {
    use super::common::tests::mainnet::{is_consumed, stored_approval};
    use std::sync::atomic::Ordering;
    for tool in Tool::ALL {
        let run = ClassicRun::with(
            tool,
            |raw| {
                raw + "\n[[rules]]\nmatch = { tool = \"stellar_transaction_status\", \
                       chain = \"stellar:mainnet\" }\ncriteria = []\ndecision = \"allow\"\n"
            },
            |_| {},
            |_| {},
        )
        .await;
        let committed = run.commit_with(nonce_free(&run)).await;
        assert_eq!(committed["ok"], true, "{tool:?}: {committed}");
        let tx_hash = committed["data"]["tx_hash"].as_str().unwrap().to_owned();
        let nonce = &run.entry.approval_nonce;
        assert!(
            !is_consumed(&stored_approval(&run.f, nonce).unwrap()),
            "{tool:?}: the tombstone is owed after the send"
        );
        let early = transaction_status(&run, &tx_hash).await;
        assert_eq!(early["ok"], true, "{tool:?}: {early}");
        assert_eq!(
            view(&run).state,
            OperationState::SentOutcomeUnknown,
            "{tool:?}"
        );
        assert!(
            !is_consumed(&stored_approval(&run.f, nonce).unwrap()),
            "{tool:?}: the tombstone stays owed before the execution expiry"
        );

        let expired_secs = view(&run).execution_expires_at_ms.unwrap() / 1_000 + 200;
        let system_secs = stellar_agent_core::timefmt::now_unix_ms().unwrap() / 1_000;
        let _clock = stellar_agent_network::clock::set_now_ms_for_test(expired_secs * 1_000);
        for control in [&run.control, &run.oracle_control] {
            control
                .health_lead_secs
                .store(expired_secs - system_secs, Ordering::SeqCst);
        }
        let late = transaction_status(&run, &tx_hash).await;
        assert_eq!(late["ok"], true, "{tool:?}: {late}");
        let approval = stored_approval(&run.f, nonce).unwrap();
        let stellar_agent_core::approval::ApprovalKind::Consumed { tx_hash: spent, .. } =
            &approval.kind
        else {
            panic!("{tool:?}: the status call writes the tombstone: {approval:?}")
        };
        assert_eq!(
            *spent, tx_hash,
            "{tool:?}: the approval is spent on the sent hash"
        );
    }
}

/// The stored record of the run's operation in the window file.
fn stored_record(run: &ClassicRun) -> Value {
    let window = super::common::tests::mainnet::ledger(&run.f).unwrap();
    window["operations"]["records"]
        .as_array()
        .unwrap()
        .iter()
        .find(|record| record["business_id"] == run.args["business_id"])
        .cloned()
        .unwrap()
}

/// Decides the first attempt of `run` as not included: the mainnet clock moves
/// past the attempt's deadline, both endpoints answer its transaction as not
/// found, and the recovery pass at the dispatch of another preparation of
/// `tool` commits and projects the decision. Afterwards both endpoints answer
/// as before. The clock stands while the returned guard lives.
async fn decide_non_inclusion(
    run: &ClassicRun,
    tool: Tool,
    context: &str,
) -> stellar_agent_network::clock::TestClockGuard {
    use std::sync::atomic::Ordering;
    let max_time = stored_record(run)["attempts"][0]["exposure"]["identity"]["classic"]["max_time"]
        .as_u64()
        .unwrap();

    let due_secs = max_time + 7;
    let system_secs = stellar_agent_core::timefmt::now_unix_ms().unwrap() / 1_000;
    let clock = stellar_agent_network::clock::set_now_ms_for_test(due_secs * 1_000);
    for control in [&run.control, &run.oracle_control] {
        control
            .health_lead_secs
            .store(due_secs - system_secs, Ordering::SeqCst);
        control.transaction_unknown.store(true, Ordering::SeqCst);
        control.ledger_history.store(true, Ordering::SeqCst);
    }
    let other = tool
        .prepare(&run.f.server, &tool.prepare_args(&run.f))
        .await;
    let other = super::common::tests::mainnet::wire(&other);
    assert_eq!(other["ok"], true, "{context}: {other}");
    let decided = stored_record(run);
    assert_eq!(decided["state"], "not_included", "{context}: {decided}");
    let decision = &decided["attempts"][0]["decision"];
    assert_eq!(decision["projected"], true, "{context}: {decision}");
    assert!(decision["evidence_digest"].is_string(), "{context}");
    for control in [&run.control, &run.oracle_control] {
        control.transaction_unknown.store(false, Ordering::SeqCst);
        control.ledger_history.store(false, Ordering::SeqCst);
    }
    clock
}

/// A same-nonce successor. A canonical commit whose transaction both
/// endpoints answer as not found stays of unknown outcome. Once the moved
/// mainnet clock passes its deadline, the server's own recovery pass, run
/// at the dispatch of a preparation under another id, proves a checked
/// non-inclusion from the ledger past the deadline and the source sequence
/// below the attempt's, and projects it. The nonce-free commit under the
/// first id then admits a successor attempt under the same approval nonce
/// and sends it. The row runs for the four tools under both authorities.
#[tokio::test]
#[serial_test::serial(keyring)]
#[serial_test::serial(clock)]
#[serial_test::serial]
async fn a_same_nonce_successor_admits_after_a_checked_non_inclusion() {
    for tool in Tool::ALL {
        for required in [true, false] {
            let context = format!("{tool:?} approval required {required}");
            let now_ms = stellar_agent_core::timefmt::now_unix_ms().unwrap();
            let _wall = frozen_wallet_clock(now_ms);
            let run = if required {
                ClassicRun::new(tool).await
            } else {
                ClassicRun::allowed(tool).await
            };
            let first = run.commit_with(nonce_free(&run)).await;
            assert_eq!(first["ok"], true, "{context}: {first}");
            let first_sent = sent_transaction(&run.control.sent()[0]);
            let stored = stored_record(&run);
            assert_eq!(
                stored["state"], "sent_outcome_unknown",
                "{context}: {stored}"
            );
            let _clock = decide_non_inclusion(&run, tool, &context).await;

            // The raw answer, so a refusal of any form fails this assertion
            // with its text.
            let answer = super::common::tests::mainnet::answer_text(
                &run.commit_raw(nonce_free(&run)).await.unwrap(),
            );
            let successor: Value = serde_json::from_str(&answer).unwrap_or(Value::Null);
            assert_eq!(successor["ok"], true, "{context}: {answer}");
            let sent = run.control.sent();
            assert_eq!(sent.len(), 1, "{context}: one successor send");
            let successor_sent = sent_transaction(&sent[0]);
            assert_eq!(
                successor_sent.seq_num, first_sent.seq_num,
                "{context}: the successor takes the unconsumed sequence"
            );
            let records = authorizations(&run.f);
            assert_eq!(records.len(), 2, "{context}: {records:?}");
            if required {
                assert!(
                    records
                        .iter()
                        .all(|record| record["approval_nonce"] == run.entry.approval_nonce),
                    "{context}: one approval nonce: {records:?}"
                );
            }
            assert_eq!(view(&run).attempts, 2, "{context}");
        }
    }
}

/// A receipt mark that fails after the consumption ends the attempt with an
/// unknown outcome and nothing is sent. The approval of an envelope record is
/// then spent on that transaction. A canonical record keeps its approval, and
/// after a checked non-inclusion its retry sends under the same approval nonce.
#[tokio::test]
#[serial_test::serial(keyring)]
#[serial_test::serial(clock)]
#[serial_test::serial]
async fn a_failed_receipt_mark_spends_the_approval_nonce_unless_a_canonical_retry_needs_it() {
    use super::common::tests::mainnet::{is_consumed, stored_approval};
    let tool = Tool::Pay;
    for canonical in [false, true] {
        let context = format!("canonical {canonical}");
        let _wall = frozen_wallet_clock(stellar_agent_core::timefmt::now_unix_ms().unwrap());
        let mut run = ClassicRun::new(tool).await;
        if !canonical {
            run = run.envelope_route();
        }
        let args = if canonical {
            nonce_free(&run)
        } else {
            run.args.clone()
        };
        let failed_mark = stellar_agent_test_support::AtomicBoolGuard::set(
            &stellar_agent_network::submission_record::FAIL_MARK_SUBMITTED,
        );
        let failed = run.commit_with(args.clone()).await;
        drop(failed_mark);
        assert_eq!(
            failed["error"]["code"], "submission.record_unavailable",
            "{context}: {failed}"
        );
        assert_eq!(run.control.count("sendTransaction"), 0, "{context}");
        assert_eq!(
            stored_record(&run)["state"],
            "sent_outcome_unknown",
            "{context}"
        );
        assert_eq!(
            is_consumed(&stored_approval(&run.f, &run.entry.approval_nonce).unwrap()),
            !canonical,
            "{context}"
        );
        if !canonical {
            continue;
        }

        let _clock = decide_non_inclusion(&run, tool, &context).await;
        let retried = run.commit_with(args).await;
        assert_eq!(retried["ok"], true, "{context}: {retried}");
        assert_eq!(run.control.count("sendTransaction"), 1, "{context}");
        assert_eq!(view(&run).attempts, 2, "{context}");
    }
}

/// A run that prepared a payment to a contract address, with `fee` when one is
/// given, under rules that allow it. Its commit waits one second for an outcome.
/// The double answers at once, so a longer wait gives no other outcome.
pub(super) async fn contract_run(fee: Option<&str>) -> ClassicRun {
    let contract = format!("{}", stellar_strkey::Contract([2; 32]));
    let mut run = ClassicRun::build(
        Tool::Pay,
        None,
        |raw| {
            stellar_agent_core::approval::protected_fixtures::with_contract_payments(
                &raw, &contract, 100_000,
            )
        },
        |profile| profile.submit_timeout_seconds = Some(1),
        |_| {},
    )
    .await;
    for control in [&run.control, &run.oracle_control] {
        control
            .sac_resource_fee
            .store(40_000, std::sync::atomic::Ordering::SeqCst);
    }
    run.args = Tool::Pay.prepare_args(&run.f);
    run.args["destination"] = contract.into();
    run.args["fee"] = json!(fee);
    let prepared = wire(&Tool::Pay.prepare(&run.f.server, &run.args).await);
    assert_eq!(prepared["ok"], true, "{prepared}");
    for field in ["envelope_xdr", "nonce", "expires_at_unix_ms"] {
        run.args[field] = prepared["data"][field].clone();
    }
    run
}

/// A contract payment whose answer is lost is sent once. After a restart, two
/// retries that wait at the entry probe together answer with the open attempt.
/// The recovery pass then commits a non-inclusion that no receipt
/// acknowledges, because the receipt directory is read-only, and two such
/// retries refuse. Once the receipt is written, the non-inclusion admits one
/// successor, which sends after the acknowledgement is stored. The sends are
/// counted over the whole test.
///
/// Unix only: the failed write comes from `ReadOnlyDir`.
#[cfg(unix)]
#[tokio::test]
#[serial_test::serial(keyring)]
#[serial_test::serial(clock)]
#[serial_test::serial]
async fn contract_payment_lost_response_blocks_a_successor() {
    use super::operation_replay_tests::attempt_and_intent;
    use std::sync::atomic::Ordering;
    let _wall = frozen_wallet_clock(stellar_agent_core::timefmt::now_unix_ms().unwrap());
    let mut run = contract_run(None).await;
    let contract = run.args["destination"].clone();
    for control in [&run.control, &run.oracle_control] {
        control.transaction_unknown.store(true, Ordering::SeqCst);
        control.ledger_history.store(true, Ordering::SeqCst);
    }
    run.control.clear();
    // `ClassicRun::commit_with` clears the counts, so every commit goes to the
    // server directly.
    let commit = async |run: &ClassicRun| {
        wire(
            &Tool::Pay
                .commit(&run.f.server, nonce_free(run))
                .await
                .unwrap(),
        )
    };
    let sends = |run: &ClassicRun| run.control.count("sendTransaction");
    let lost = commit(&run).await;
    assert_eq!(lost["error"]["code"], "submission.tx_timeout", "{lost}");
    assert_eq!(sends(&run), 1, "the first send");

    let retry_twice = async |run: &ClassicRun| {
        // The double answers one request at a time, so a hook that waits for the
        // second probe would keep it out. The first answer is due in an hour,
        // and the second probe moves the clock of the double's runtime there.
        const HELD_MS: u64 = 3_600_000;
        let probes = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let arrived = std::sync::Arc::clone(&probes);
        let control = std::sync::Arc::clone(&run.control);
        run.control.on_request(move |method| {
            if method != "getNetwork" {
                return;
            }
            match arrived.fetch_add(1, Ordering::SeqCst) {
                0 => control.network_delay_ms.store(HELD_MS, Ordering::SeqCst),
                1 => {
                    control.network_delay_ms.store(0, Ordering::SeqCst);
                    tokio::spawn(async {
                        tokio::time::pause();
                        tokio::time::advance(std::time::Duration::from_millis(HELD_MS)).await;
                        tokio::time::resume();
                    });
                }
                _ => {}
            }
        });
        let (one, two) = tokio::join!(commit(run), commit(run));
        *run.control.on_request.lock().unwrap() = None;
        assert!(probes.load(Ordering::SeqCst) >= 2, "{one} {two}");
        assert_eq!(sends(run), 1, "{one} {two}");
        [one, two]
    };
    run.restart().unwrap();
    for retry in retry_twice(&run).await {
        assert_eq!(retry["data"]["status"], "replayed", "{retry}");
        assert_eq!(retry["data"]["destination"], contract, "{retry}");
    }
    let open = stored_record(&run);
    assert_eq!(open["state"], "sent_outcome_unknown", "{open}");

    let max_time = open["attempts"][0]["exposure"]["identity"]["classic"]["max_time"]
        .as_u64()
        .unwrap();
    let _clock = move_authorization_clock(&run, (max_time + 7) * 1_000);
    let receipts = super::common::tests::mainnet::ReadOnlyDir::new(
        &stellar_agent_core::profile::receipt::default_receipts_dir().unwrap(),
    );
    let other = wire(
        &Tool::Pay
            .prepare(&run.f.server, &Tool::Pay.prepare_args(&run.f))
            .await,
    );
    let decided = stored_record(&run);
    assert_eq!(decided["state"], "not_included", "{decided} {other}");
    // The decision names the field only once a receipt acknowledges it.
    let acknowledged = |attempt: &Value| {
        attempt["decision"]
            .as_object()
            .unwrap_or_else(|| panic!("a decision: {attempt}"))
            .get("projected")
            .cloned()
    };
    assert_eq!(acknowledged(&decided["attempts"][0]), None, "{decided}");
    for retry in retry_twice(&run).await {
        assert_eq!(retry["error"]["code"], "recovery.retry_refused", "{retry}");
    }
    assert_eq!(
        acknowledged(&stored_record(&run)["attempts"][0]),
        None,
        "a retry acknowledges nothing"
    );
    assert_eq!(view(&run).attempts, 1);

    drop(receipts);
    let successor = commit(&run).await;
    assert_eq!(
        successor["error"]["code"], "submission.tx_timeout",
        "{successor}"
    );
    assert_eq!(sends(&run), 2, "{successor}");
    let at_send = run.control.state_at_send.lock().unwrap()[1].clone();
    let business_id = run.args["business_id"].as_str().unwrap();
    let (attempt, _) = attempt_and_intent(&at_send, business_id).unwrap();
    assert_eq!(
        acknowledged(&attempt),
        Some(true.into()),
        "the acknowledgement is stored before the successor sends"
    );
    assert_eq!(
        acknowledged(&stored_record(&run)["attempts"][0]),
        Some(true.into()),
        "the acknowledgement outlives the successor's timeout"
    );
    assert_eq!(view(&run).attempts, 2);
}

/// The negative rows of the same-nonce successor. Both endpoints answer the
/// transaction as not found. With the mainnet clock 2 seconds before the
/// first attempt's deadline, the recovery pass does not select the attempt:
/// recovery stays required, first due 6 seconds after the deadline, and no
/// run is reserved. Once the clock passes that due time, the pass reads both
/// endpoints' history, but the ledger they answer closed at the deadline, so
/// it proves no expiry: the pass records pending evidence and stops awaiting
/// expiry. In both rows the record stays of unknown outcome, the commit
/// answers with its stored state, sends nothing, and the record keeps one
/// attempt. The rows run for the four tools under both authorities.
#[tokio::test]
#[serial_test::serial(keyring)]
#[serial_test::serial(clock)]
#[serial_test::serial]
async fn a_commit_before_the_first_deadline_sends_nothing() {
    use std::sync::atomic::Ordering;
    use stellar_agent_network::policy_state::{
        RecoveryClass, RecoveryRunState, RecoveryRunView, RecoveryStopReason,
    };
    for tool in Tool::ALL {
        for required in [true, false] {
            let context = format!("{tool:?} approval required {required}");
            let now_ms = stellar_agent_core::timefmt::now_unix_ms().unwrap();
            let _wall = frozen_wallet_clock(now_ms);
            let run = if required {
                ClassicRun::new(tool).await
            } else {
                ClassicRun::allowed(tool).await
            };
            let first = run.commit_with(nonce_free(&run)).await;
            assert_eq!(first["ok"], true, "{context}: {first}");
            let stored = stored_record(&run);
            let max_time = stored["attempts"][0]["exposure"]["identity"]["classic"]["max_time"]
                .as_u64()
                .unwrap();
            let index = u32::try_from(stored["attempts"][0]["index"].as_u64().unwrap()).unwrap();
            let schedule = |now_ms| {
                OperationStatus::new(&run.f.server.window_store, run.f.server.security_profile())
                    .recovery_run_view(view(&run).operation_id, index, now_ms)
                    .unwrap()
            };
            for control in [&run.control, &run.oracle_control] {
                control.transaction_unknown.store(true, Ordering::SeqCst);
                control.ledger_history.store(true, Ordering::SeqCst);
            }

            // Two seconds before the deadline the pass does not select the
            // attempt.
            let before_ms = (max_time - 2) * 1_000;
            let clock = move_authorization_clock(&run, before_ms);
            let other = super::common::tests::mainnet::wire(
                &tool
                    .prepare(&run.f.server, &tool.prepare_args(&run.f))
                    .await,
            );
            assert_eq!(other["ok"], true, "{context}: {other}");
            let record = stored_record(&run);
            assert_eq!(
                record["state"], "sent_outcome_unknown",
                "{context}: the pass before the deadline proves nothing"
            );
            assert_eq!(
                schedule(before_ms),
                Some(RecoveryRunView {
                    state: RecoveryRunState::RecoveryRequired,
                    class: Some(RecoveryClass::Automatic),
                    earliest_retry_ms: Some((max_time + 6) * 1_000),
                    effective_stops: 0,
                }),
                "{context}: recovery is first due 6 seconds after the deadline: {record}"
            );
            assert!(
                record["attempts"][0]["recovery_run"].is_null(),
                "{context}: the pass reserves no run before the due time: {record}"
            );
            let repeat = run.commit_with(nonce_free(&run)).await;
            assert_eq!(repeat["data"]["status"], "replayed", "{context}: {repeat}");
            assert_eq!(run.control.count("sendTransaction"), 0, "{context}");
            assert_eq!(view(&run).attempts, 1, "{context}");
            drop(clock);

            // Past the due time the pass runs, but both endpoints answer the
            // ledger as closed at the deadline, not past it.
            let due_secs = max_time + 7;
            let clock = move_authorization_clock(&run, due_secs * 1_000);
            for control in [&run.control, &run.oracle_control] {
                control
                    .stale_close_age_secs
                    .store(due_secs - max_time, Ordering::SeqCst);
            }
            let other = super::common::tests::mainnet::wire(
                &tool
                    .prepare(&run.f.server, &tool.prepare_args(&run.f))
                    .await,
            );
            assert_eq!(other["ok"], true, "{context}: {other}");
            let record = stored_record(&run);
            assert_eq!(
                record["state"], "sent_outcome_unknown",
                "{context}: a ledger closed at the deadline proves no expiry: {record}"
            );
            let attempt = &record["attempts"][0];
            let closes: Vec<_> = attempt["evidence"]
                .as_array()
                .unwrap()
                .iter()
                .filter_map(|row| row["answer"]["ledger"]["close_time"].as_u64())
                .collect();
            assert_eq!(
                closes,
                [max_time, max_time],
                "{context}: both endpoints answer the ledger closed at the deadline: {record}"
            );
            assert_eq!(
                attempt["recovery"]["last_outcome"], "evidence_pending",
                "{context}: {record}"
            );
            assert_eq!(
                attempt["recovery"]["diagnostic"]["text"], "sequence_pending",
                "{context}: no sequence release follows: {record}"
            );
            assert_eq!(
                attempt["recovery_run"]["stop"]["reason"], "awaiting_expiry",
                "{context}: {record}"
            );
            assert_eq!(
                schedule(due_secs * 1_000),
                Some(RecoveryRunView {
                    state: RecoveryRunState::Stopped(RecoveryStopReason::AwaitingExpiry),
                    class: Some(RecoveryClass::Automatic),
                    earliest_retry_ms: Some(due_secs * 1_000 + 30_000),
                    effective_stops: 1,
                }),
                "{context}: the stop retries after its first backoff: {record}"
            );
            let repeat = run.commit_with(nonce_free(&run)).await;
            assert_eq!(repeat["data"]["status"], "replayed", "{context}: {repeat}");
            assert_eq!(run.control.count("sendTransaction"), 0, "{context}");
            assert_eq!(view(&run).attempts, 1, "{context}");
            drop(clock);
        }
    }
}

/// Moves the mainnet authorization clock to `now_ms` and sets both doubles'
/// `health_lead_secs` to the forward offset from the active wall clock. The
/// wall and policy clocks keep their current sources.
fn move_authorization_clock(
    run: &ClassicRun,
    now_ms: u64,
) -> stellar_agent_network::clock::TestClockGuard {
    let system_secs = stellar_agent_core::timefmt::now_unix_ms().unwrap() / 1_000;
    for control in [&run.control, &run.oracle_control] {
        control.health_lead_secs.store(
            (now_ms / 1_000).saturating_sub(system_secs),
            std::sync::atomic::Ordering::SeqCst,
        );
    }
    stellar_agent_network::clock::set_now_ms_for_test(now_ms)
}

/// The last whole second strictly before `end_ms`, in Unix seconds: the
/// authority holds strictly before its end.
fn last_second_before(end_ms: u64) -> u64 {
    if end_ms.is_multiple_of(1_000) {
        end_ms / 1_000 - 1
    } else {
        end_ms / 1_000
    }
}

/// Installs a wallet clock on this thread and its mounted RPC responders that
/// reads the host time with its milliseconds set to `millis`, so every instant
/// the wallet records falls at that offset from a whole second.
fn clock_at_millis(millis: u64) -> WallClockGuard {
    install_wall_clock(std::sync::Arc::new(
        stellar_agent_core::timefmt::MockClock::new(move || {
            let host = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_millis();
            Ok(u64::try_from(host).unwrap() / 1_000 * 1_000 + millis)
        }),
    ))
}

/// A rebuilt deadline is the earlier of 120 seconds after the rebuild and
/// the last whole second strictly before the authority's end. Under an
/// approval the end is the approval's execution end. Here the consent, and
/// so that end, falls half a second past a whole second: a commit 60 seconds
/// before the end sends an envelope whose deadline is that whole second.
#[tokio::test]
#[serial_test::serial(keyring)]
#[serial_test::serial(clock)]
#[serial_test::serial]
async fn the_rebuilt_deadline_never_passes_the_approval_authority() {
    let _wallet_clock = clock_at_millis(500);
    for tool in Tool::ALL {
        let run = ClassicRun::new(tool).await;
        let end_ms =
            ApprovalStatus::new(&run.f.server.window_store, run.f.server.security_profile())
                .find_by_nonce(&run.entry.approval_nonce)
                .unwrap()
                .unwrap()
                .record
                .consent
                .expect("the fixture consents")
                .execution_expires_at_ms;
        assert_eq!(end_ms % 1_000, 500, "{tool:?}: a fractional end");
        let _clock = move_authorization_clock(&run, end_ms - 60_000);
        let result = run.commit_with(nonce_free(&run)).await;
        assert_eq!(result["ok"], true, "{tool:?}: {result}");
        let sent = run.control.sent();
        assert_eq!(sent.len(), 1, "{tool:?}");
        assert_eq!(
            sent_deadline(&sent[0]),
            end_ms / 1_000,
            "{tool:?}: the deadline is the whole second before the execution end"
        );
        assert_eq!(sent_deadline(&sent[0]), last_second_before(end_ms));
    }
}

/// Under policy authority the end is the commit decision's governing end,
/// 600 seconds after its evaluation instant. The commit evaluates on the
/// wallet clock, here at a whole second, while its authorization clock
/// stands 540 seconds later. The rebuild runs 60 seconds before an end of
/// whole seconds, so the sent deadline is one second before that end.
#[tokio::test]
#[serial_test::serial(keyring)]
#[serial_test::serial(clock)]
#[serial_test::serial]
async fn the_rebuilt_deadline_never_passes_the_policy_authority() {
    let _wallet_clock = clock_at_millis(0);
    for tool in Tool::ALL {
        let run = ClassicRun::allowed(tool).await;
        let rebuild_ms = stellar_agent_core::timefmt::now_unix_ms().unwrap() + 540_000;
        let _clock = move_authorization_clock(&run, rebuild_ms);
        let result = run.commit_with(nonce_free(&run)).await;
        assert_eq!(result["ok"], true, "{tool:?}: {result}");
        let records = authorizations(&run.f);
        assert_eq!(records.len(), 1, "{tool:?}");
        let end_ms = records[0]["policy_authority"]["governing_until_ms"]
            .as_u64()
            .unwrap();
        assert_eq!(end_ms % 1_000, 0, "{tool:?}: an end of whole seconds");
        assert!(
            end_ms / 1_000 < rebuild_ms / 1_000 + 120,
            "{tool:?}: the end comes before 120 seconds after the rebuild"
        );
        let sent = run.control.sent();
        assert_eq!(sent.len(), 1, "{tool:?}");
        assert_eq!(
            sent_deadline(&sent[0]),
            end_ms / 1_000 - 1,
            "{tool:?}: the deadline is one second before the governing end"
        );
        assert_eq!(sent_deadline(&sent[0]), last_second_before(end_ms));
    }
}

/// The boundary of the first rebuild: a commit exactly 120 seconds before
/// an end of whole seconds rebuilds with a deadline equal to that end, which
/// the authority does not cover. The commit rebuilds under the end and sends
/// the second before it; the resolver refuses a deadline at the end. The
/// policy clock stands still at a whole second during the commit, so the
/// governing end is known before it.
#[tokio::test]
#[serial_test::serial(keyring)]
#[serial_test::serial(clock)]
#[serial_test::serial]
async fn a_first_rebuild_at_the_authority_end_rebuilds_under_it() {
    for tool in Tool::ALL {
        let run = ClassicRun::allowed(tool).await;
        let evaluated_ms = stellar_agent_core::timefmt::now_unix_ms().unwrap() / 1_000 * 1_000;
        let end_ms = evaluated_ms + 600_000;
        let _wallet_clock = frozen_wallet_clock(evaluated_ms);
        let _clock = move_authorization_clock(&run, end_ms - 120_000);
        run.oracle_control.clear();
        let result = run.commit_with(nonce_free(&run)).await;
        assert_eq!(result["ok"], true, "{tool:?}: {result}");
        // The fixture's create-account value is below the cross-check
        // threshold, so that commit takes no witness at all; every other tool
        // takes exactly one, over the final clipped envelope.
        let (status, witnesses) = if tool == Tool::CreateAccount {
            ("not_required", 0)
        } else {
            ("passed", 1)
        };
        assert_eq!(
            result["data"]["cross_check"]["status"], status,
            "{tool:?}: {result}"
        );
        assert_eq!(
            run.oracle_control.count("getLedgerEntries"),
            witnesses,
            "{tool:?}: only the final clipped envelope is witnessed"
        );
        let records = authorizations(&run.f);
        assert_eq!(
            records[0]["policy_authority"]["governing_until_ms"], end_ms,
            "{tool:?}: the governing end"
        );
        let sent = run.control.sent();
        assert_eq!(sent.len(), 1, "{tool:?}");
        assert_eq!(
            sent_deadline(&sent[0]),
            end_ms / 1_000 - 1,
            "{tool:?}: the deadline is the second before the end"
        );
    }
}

/// A frozen wallet clock at `now_ms` on this thread and its mounted RPC
/// responders.
fn frozen_wallet_clock(now_ms: u64) -> WallClockGuard {
    install_wall_clock(std::sync::Arc::new(
        stellar_agent_core::timefmt::MockClock::new(move || Ok(now_ms)),
    ))
}

/// A successor's deadline never passes the record's execution end. Under
/// policy authority the first commit, evaluated at a whole second, sets the
/// record's execution end 600 seconds later. After its checked non-inclusion
/// the successor commit takes a fresh decision 10 seconds later, whose own
/// end lies 10 seconds past the record's. Begun 60 seconds before the
/// record's end, the successor sends the second before that end.
#[tokio::test]
#[serial_test::serial(keyring)]
#[serial_test::serial(clock)]
#[serial_test::serial]
async fn a_successor_stays_inside_the_record_execution_window() {
    use std::sync::atomic::Ordering;
    let tool = Tool::CreateAccount;
    let run = ClassicRun::allowed(tool).await;
    let first_ms = stellar_agent_core::timefmt::now_unix_ms().unwrap() / 1_000 * 1_000;
    let record_end_ms = first_ms + 600_000;
    let wallet_clock = frozen_wallet_clock(first_ms);
    let first = run.commit_with(nonce_free(&run)).await;
    assert_eq!(first["ok"], true, "{first}");
    assert_eq!(
        view(&run).execution_expires_at_ms,
        Some(record_end_ms),
        "the first authority sets the record's execution end"
    );
    let max_time =
        stored_record(&run)["attempts"][0]["exposure"]["identity"]["classic"]["max_time"]
            .as_u64()
            .unwrap();

    let recovery_clock = move_authorization_clock(&run, (max_time + 7) * 1_000);
    for control in [&run.control, &run.oracle_control] {
        control.transaction_unknown.store(true, Ordering::SeqCst);
        control.ledger_history.store(true, Ordering::SeqCst);
    }
    let other = super::common::tests::mainnet::wire(
        &tool
            .prepare(&run.f.server, &tool.prepare_args(&run.f))
            .await,
    );
    assert_eq!(other["ok"], true, "{other}");
    assert_eq!(stored_record(&run)["state"], "not_included");
    for control in [&run.control, &run.oracle_control] {
        control.transaction_unknown.store(false, Ordering::SeqCst);
        control.ledger_history.store(false, Ordering::SeqCst);
    }
    drop(recovery_clock);
    drop(wallet_clock);

    let _wallet_clock = frozen_wallet_clock(first_ms + 10_000);
    let _clock = move_authorization_clock(&run, record_end_ms - 60_000);
    let successor = run.commit_with(nonce_free(&run)).await;
    assert_eq!(successor["ok"], true, "{successor}");
    let records = authorizations(&run.f);
    assert_eq!(records.len(), 2, "{records:?}");
    assert!(
        records.iter().any(
            |record| record["policy_authority"]["governing_until_ms"] == record_end_ms + 10_000
        ),
        "the successor's own decision ends 10 seconds after the record: {records:?}"
    );
    let sent = run.control.sent();
    assert_eq!(sent.len(), 1);
    assert_eq!(
        sent_deadline(&sent[0]),
        record_end_ms / 1_000 - 1,
        "the successor's deadline is the second before the record's execution end"
    );
    assert_eq!(view(&run).attempts, 2);
}

/// A rebuilt deadline is the last whole second before the authority's end
/// when that end comes first. The policy clock stands 30 seconds behind the
/// host, on a whole second plus 500 ms, so the commit decision's governing
/// end, 600 seconds later, ends both authorities: under an approval it comes
/// before the consent's execution end. A commit 60 seconds before that end
/// sends the whole second before it.
#[tokio::test]
#[serial_test::serial(keyring)]
#[serial_test::serial(clock)]
#[serial_test::serial]
async fn the_rebuilt_deadline_is_the_last_whole_second_before_the_authority_end() {
    for tool in Tool::ALL {
        for required in [true, false] {
            let context = format!("{tool:?} approval required {required}");
            let run = if required {
                ClassicRun::new(tool).await
            } else {
                ClassicRun::allowed(tool).await
            };
            let host_ms = stellar_agent_core::timefmt::now_unix_ms().unwrap();
            let policy_ms = (host_ms / 1_000 - 30) * 1_000 + 500;
            let end_ms = policy_ms + 600_000;
            let _policy =
                stellar_agent_core::policy::v1::criteria::state_store::set_query_time_for_test(
                    policy_ms,
                );
            let _clock = move_authorization_clock(&run, end_ms - 60_000);
            let result = run.commit_with(nonce_free(&run)).await;
            assert_eq!(result["ok"], true, "{context}: {result}");
            let sent = run.control.sent();
            assert_eq!(sent.len(), 1, "{context}");
            assert_eq!(
                sent_deadline(&sent[0]),
                end_ms / 1_000,
                "{context}: the last whole second before the authority's end"
            );
        }
    }
}

/// Changing any stored term of the run's nonce-free commit refuses
/// `operation.business_id_conflict` and sends nothing.
pub(super) async fn assert_conflicts(run: &ClassicRun, stage: &str) {
    let other = stellar_agent_test_support::signed_envelope::account_id_for_seed([9; 32]);
    let issuer = stellar_agent_test_support::signed_envelope::account_id_for_seed([7; 32]);
    let changes = match run.tool {
        Tool::Pay => vec![
            ("destination", json!(other)),
            ("amount_in_stroops", json!("11")),
            ("asset", json!(format!("USD:{issuer}"))),
            ("memo_text", json!("other")),
        ],
        Tool::CreateAccount => vec![
            ("destination", json!(other)),
            ("starting_balance", json!("2 XLM")),
        ],
        Tool::Trustline => vec![("from", json!(other))],
        Tool::Claim => vec![
            ("source_account", json!(other)),
            ("balance_id", json!("cd".repeat(32))),
        ],
    };
    for (field, value) in changes {
        let mut args = nonce_free(run);
        args[field] = value;
        let refused = run.commit_with(args).await;
        assert_eq!(
            refused["error"]["code"], "operation.business_id_conflict",
            "{:?} {stage} {field}: {refused}",
            run.tool
        );
        assert_eq!(
            refused["error"]["message"],
            "business_id cannot be matched to this request; check the status of the operation under this business_id before you use another business_id"
        );
        assert_eq!(run.control.count("sendTransaction"), 0, "{:?}", run.tool);
    }
}

/// After a server restart, each canonical commit signs and sends without
/// the preparation's envelope, process nonce and expiry. A commit whose
/// lasting argument differs from the stored intent refuses before anything
/// is sent, and a repeat after success, with a nonce no server minted,
/// answers with the stored state.
#[tokio::test]
#[serial_test::serial(keyring)]
#[serial_test::serial(clock)]
#[serial_test::serial]
async fn mcp_four_classics_restart_without_process_nonce() {
    for tool in Tool::ALL {
        let mut run = ClassicRun::new(tool).await;
        run.restart().unwrap();
        assert_conflicts(&run, "waiting").await;

        let result = run.commit_with(nonce_free(&run)).await;
        assert_eq!(result["ok"], true, "{tool:?}: {result}");
        assert!(result["data"]["tx_hash"].is_string(), "{tool:?}: {result}");
        assert_eq!(run.control.count("sendTransaction"), 1, "{tool:?}");

        for id in [
            run.args["business_id"].clone(),
            Value::Null,
            json!("invalid id"),
        ] {
            let mut wrong_chain = run.args.clone();
            wrong_chain["chain_id"] = json!("stellar:testnet");
            wrong_chain["business_id"] = id;
            let result = run.commit_raw(wrong_chain).await;
            assert!(
                matches!(&result, Err(error) if error.code == rmcp::model::ErrorCode::INVALID_PARAMS
                && error.message.starts_with("chain_id mismatch:")),
                "{tool:?} must check the chain regardless of business id: {result:?}"
            );
            assert!(
                run.control.methods().is_empty(),
                "{tool:?} probed before chain validation"
            );
        }

        let mut repeat = nonce_free(&run);
        repeat["nonce"] = json!("not-a-minted-nonce");
        let replayed = run.commit_with(repeat).await;
        assert_eq!(
            replayed["data"]["status"], "replayed",
            "{tool:?}: {replayed}"
        );
        assert_eq!(run.control.count("sendTransaction"), 0, "{tool:?}");
        assert_conflicts(&run, "retained").await;
    }
}

/// Each canonical tool runs the whole path under both authorities: one send
/// of a rebuilt envelope under one authorization record, which names the
/// approval under an approval requirement and none under `Allow`; the
/// approval record is consumed; a repeat sends nothing.
#[tokio::test]
#[serial_test::serial(keyring)]
#[serial_test::serial(clock)]
#[serial_test::serial]
async fn mcp_canonical_full_path_matrix() {
    for tool in Tool::ALL {
        for required in [true, false] {
            let context = format!("{tool:?} approval required {required}");
            let run = if required {
                ClassicRun::new(tool).await
            } else {
                ClassicRun::allowed(tool).await
            };
            let result = run.commit_with(nonce_free(&run)).await;
            assert_eq!(result["ok"], true, "{context}: {result}");
            assert_eq!(run.control.count("sendTransaction"), 1, "{context}");
            assert_eq!(run.seed_reads(), 1, "{context}: one signature");
            let records = authorizations(&run.f);
            assert_eq!(records.len(), 1, "{context}: {records:?}");
            let operation = view(&run);
            assert_eq!(operation.attempts, 1, "{context}");
            let approval =
                ApprovalStatus::new(&run.f.server.window_store, run.f.server.security_profile())
                    .find_by_operation(operation.operation_id)
                    .unwrap();
            if required {
                assert_eq!(
                    records[0]["approval_nonce"], run.entry.approval_nonce,
                    "{context}: {records:?}"
                );
                assert_eq!(
                    approval.unwrap().record.state,
                    ApprovalState::Consumed,
                    "{context}"
                );
            } else {
                assert!(records[0]["approval_nonce"].is_null(), "{context}");
                assert!(approval.is_none(), "{context}");
            }
            let repeat = run.commit_with(nonce_free(&run)).await;
            assert_eq!(repeat["data"]["status"], "replayed", "{context}: {repeat}");
            assert_eq!(run.control.count("sendTransaction"), 0, "{context}");
        }
    }
}

/// The claimable balance entries of the fixture with the balance's amount
/// set to `amount`.
fn entries_with_claim_amount(f: &Fixture, amount: i64) -> Vec<Value> {
    use stellar_xdr::{LedgerEntryData, Limits, ReadXdr as _, WriteXdr as _};
    fixture_entries(f)
        .into_iter()
        .map(|mut entry| {
            if let Ok(LedgerEntryData::ClaimableBalance(mut balance)) =
                LedgerEntryData::from_xdr_base64(entry["xdr"].as_str().unwrap(), Limits::none())
            {
                balance.amount = amount;
                entry["xdr"] = json!(
                    LedgerEntryData::ClaimableBalance(balance)
                        .to_xdr_base64(Limits::none())
                        .unwrap()
                );
            }
            entry
        })
        .collect()
}

#[tokio::test]
#[serial_test::serial(keyring)]
#[serial_test::serial(clock)]
#[serial_test::serial]
async fn mcp_claim_equivocating_primary_never_signs() {
    use stellar_agent_network::signing::envelope_signing::sign_requests_on_this_thread;
    let run = ClassicRun::new(Tool::Claim).await;
    let balance = |amount| {
        use stellar_xdr::{LedgerEntryData, Limits, ReadXdr as _};
        entries_with_claim_amount(&run.f, amount)
            .into_iter()
            .find(|entry| {
                matches!(
                    LedgerEntryData::from_xdr_base64(
                        entry["xdr"].as_str().unwrap(),
                        Limits::none()
                    ),
                    Ok(LedgerEntryData::ClaimableBalance(_))
                )
            })
            .unwrap()
    };
    *run.control.claim_answers.lock().unwrap() = [balance(20), balance(10)].into();
    *run.oracle_control.entries.lock().unwrap() = Some(entries_with_claim_amount(&run.f, 20));
    let signs = sign_requests_on_this_thread();
    let result = run.commit_with(nonce_free(&run)).await;
    assert_eq!(
        sign_requests_on_this_thread(),
        signs,
        "no signature with approved amount 10 and witnessed amount 20: {result}; reads {:?}",
        run.control.claim_trace.lock().unwrap()
    );
    assert!(run.control.sent().is_empty());
    assert_eq!(result["error"]["code"], "simulation.divergence", "{result}");
}

/// The fixture's ledger entries with `edit` applied to each entry's data.
fn entries_edited(f: &Fixture, edit: impl Fn(&mut stellar_xdr::LedgerEntryData)) -> Vec<Value> {
    use stellar_xdr::{LedgerEntryData, Limits, ReadXdr as _, WriteXdr as _};
    fixture_entries(f)
        .into_iter()
        .map(|mut entry| {
            let mut data =
                LedgerEntryData::from_xdr_base64(entry["xdr"].as_str().unwrap(), Limits::none())
                    .unwrap();
            edit(&mut data);
            entry["xdr"] = json!(data.to_xdr_base64(Limits::none()).unwrap());
            entry
        })
        .collect()
}

/// The canonical commit `args` of `run` against the ledger `entries`, which
/// both the primary and the oracle answer, refuses with `code` before
/// anything is minted or sent.
async fn assert_canonical_refusal(run: &ClassicRun, args: Value, entries: Vec<Value>, code: &str) {
    *run.control.entries.lock().unwrap() = Some(entries.clone());
    *run.oracle_control.entries.lock().unwrap() = Some(entries);
    let refused = run.commit_with(args).await;
    assert_eq!(refused["error"]["code"], code, "{:?}: {refused}", run.tool);
    assert_eq!(run.control.count("sendTransaction"), 0, "{code}");
    assert!(
        authorizations(&run.f).is_empty(),
        "{code}: nothing is minted"
    );
    assert_eq!(view(run).attempts, 0, "{code}: no attempt begins");
    *run.control.entries.lock().unwrap() = None;
    *run.oracle_control.entries.lock().unwrap() = None;
}

/// A retained canonical record replays only for its own tool: after a
/// create-account under an id has been sent, a trustline commit of the same
/// source under that id refuses `operation.business_id_conflict` and sends
/// nothing, as it does while the create-account record waits.
#[tokio::test]
#[serial_test::serial(keyring)]
#[serial_test::serial(clock)]
#[serial_test::serial]
async fn a_retained_record_of_another_tool_refuses_the_conflict() {
    let run = ClassicRun::allowed(Tool::Trustline).await;
    let create = Tool::CreateAccount.prepare_args(&run.f);
    let prepared = super::common::tests::mainnet::wire(
        &Tool::CreateAccount.prepare(&run.f.server, &create).await,
    );
    assert_eq!(prepared["ok"], true, "{prepared}");
    run.control.clear();
    let sent = super::common::tests::mainnet::wire(
        &Tool::CreateAccount
            .commit(&run.f.server, create.clone())
            .await
            .unwrap(),
    );
    assert_eq!(sent["ok"], true, "{sent}");
    assert!(sent["data"]["tx_hash"].is_string(), "{sent}");

    let mut args = nonce_free(&run);
    args["business_id"] = create["business_id"].clone();
    let refused = run.commit_with(args).await;
    assert_eq!(
        refused["error"]["code"], "operation.business_id_conflict",
        "{refused}"
    );
    assert_eq!(run.control.count("sendTransaction"), 0);
    let id = BusinessId::parse(create["business_id"].as_str().unwrap()).unwrap();
    let record = OperationStatus::new(&run.f.server.window_store, run.f.server.security_profile())
        .view(&id)
        .unwrap()
        .unwrap();
    assert_eq!(
        record.attempts, 1,
        "the create-account record keeps its attempt"
    );
}

/// The canonical commits repeat the gates of the envelope route on the
/// ledger read at commit: an issuer that enabled clawback after the
/// trustline preparation refuses `trustline.clawback_opt_in_required`; a
/// balance whose claimant changed refuses `claim.not_claimant`, and one whose
/// predicate no longer holds `claim.predicate_not_satisfied`. A trustline
/// commit under the id of a create-account intent of the same source refuses
/// `operation.business_id_conflict`.
#[tokio::test]
#[serial_test::serial(keyring)]
#[serial_test::serial(clock)]
#[serial_test::serial]
async fn canonical_commits_repeat_the_ledger_gates() {
    use stellar_xdr::{AccountFlags, ClaimPredicate, Claimant, LedgerEntryData};
    let issuer = stellar_agent_test_support::signed_envelope::account_id_for_seed([7; 32]);
    let other = stellar_agent_test_support::signed_envelope::account_id_for_seed([9; 32]);

    let mut run = ClassicRun::build(
        Tool::Trustline,
        None,
        |raw| raw,
        |_| {},
        |args| args["fee"] = json!("200"),
    )
    .await;
    let clawback = entries_edited(&run.f, |data| {
        if let LedgerEntryData::Account(account) = data
            && account.account_id.to_string() == issuer
        {
            account.flags |= AccountFlags::ClawbackEnabledFlag as u32;
        }
    });
    assert_canonical_refusal(
        &run,
        nonce_free(&run),
        clawback.clone(),
        "trustline.clawback_opt_in_required",
    )
    .await;
    let mut create = Tool::CreateAccount.prepare_args(&run.f);
    let prepared = super::common::tests::mainnet::wire(
        &Tool::CreateAccount.prepare(&run.f.server, &create).await,
    );
    assert_eq!(prepared["ok"], true, "{prepared}");
    let mut args = nonce_free(&run);
    args["business_id"] = create["business_id"].take();
    let refused = run.commit_with(args).await;
    assert_eq!(
        refused["error"]["code"], "operation.business_id_conflict",
        "{refused}"
    );
    assert_eq!(run.control.count("sendTransaction"), 0);

    std::sync::Arc::make_mut(&mut run.f.server.profile).classic_max_fee_per_op_stroops = Some(100);
    stellar_agent_core::profile::loader::save_to_dir(
        "operator",
        &run.f.server.profile,
        run.f.server.profiles_dir.as_ref().unwrap(),
    )
    .unwrap();
    run.restart().unwrap();
    assert_canonical_refusal(
        &run,
        nonce_free(&run),
        clawback.clone(),
        "trustline.clawback_opt_in_required",
    )
    .await;
    assert_canonical_refusal(
        &run,
        nonce_free(&run),
        fixture_entries(&run.f),
        "fees.percentile_exceeds_cap",
    )
    .await;

    let run = run.envelope_route_of(|tx| {
        tx.fee = 100;
        tx.seq_num.0 += 1;
    });
    run.control.ledger_keys.lock().unwrap().clear();
    assert_canonical_refusal(
        &run,
        run.args.clone(),
        clawback.clone(),
        "simulation.divergence",
    )
    .await;
    let issuer_key = stellar_agent_test_support::xdr_fixtures::account_ledger_key_xdr(&issuer);
    assert!(
        !run.control
            .ledger_keys
            .lock()
            .unwrap()
            .contains(&issuer_key)
    );

    // The removal of the same line needs no consent of its holder.
    let removal = ClassicRun::build(
        Tool::Trustline,
        None,
        |raw| raw,
        |_| {},
        |args| args["limit_stroops"] = json!("0"),
    )
    .await;
    *removal.control.entries.lock().unwrap() = Some(clawback.clone());
    *removal.oracle_control.entries.lock().unwrap() = Some(clawback);
    let removed = removal.commit_with(nonce_free(&removal)).await;
    assert_eq!(removed["ok"], true, "{removed}");
    assert_eq!(removal.control.count("sendTransaction"), 1);

    let run = ClassicRun::allowed(Tool::Claim).await;
    let claimant = |predicate: Option<ClaimPredicate>, destination: Option<&str>| {
        let run = &run;
        entries_edited(&run.f, move |data| {
            if let LedgerEntryData::ClaimableBalance(balance) = data {
                let mut claimants = balance.claimants.to_vec();
                let Claimant::ClaimantTypeV0(first) = &mut claimants[0];
                if let Some(predicate) = &predicate {
                    first.predicate = predicate.clone();
                }
                if let Some(destination) = destination {
                    first.destination = destination.parse().unwrap();
                }
                balance.claimants = claimants.try_into().unwrap();
            }
        })
    };
    assert_canonical_refusal(
        &run,
        nonce_free(&run),
        claimant(None, Some(&other)),
        "claim.not_claimant",
    )
    .await;
    assert_canonical_refusal(
        &run,
        nonce_free(&run),
        claimant(Some(ClaimPredicate::BeforeAbsoluteTime(1)), None),
        "claim.predicate_not_satisfied",
    )
    .await;
}

/// A canonical trustline commit refuses a malformed `from` with the
/// `invalid_params` protocol error, and one naming another account matches
/// no intent under the id and refuses `operation.business_id_conflict`.
#[tokio::test]
#[serial_test::serial(keyring)]
#[serial_test::serial(clock)]
#[serial_test::serial]
async fn canonical_trustline_commit_checks_from() {
    let run = ClassicRun::allowed(Tool::Trustline).await;
    let mut args = nonce_free(&run);
    args["from"] = json!("not-a-valid-g-strkey");
    let error = run.commit_raw(args).await.unwrap_err();
    assert_eq!(error.code, rmcp::model::ErrorCode::INVALID_PARAMS);
    assert!(
        error
            .message
            .starts_with("invalid from (expected G-strkey):"),
        "{error:?}"
    );
    let other = stellar_agent_test_support::signed_envelope::account_id_for_seed([9; 32]);
    let mut args = nonce_free(&run);
    args["from"] = json!(other);
    let refused = run.commit_with(args).await;
    assert_eq!(
        refused["error"]["code"], "operation.business_id_conflict",
        "{refused}"
    );
    assert_eq!(run.control.count("sendTransaction"), 0);
}

/// A canonical refusal reaches the MCP result with its wire code: a claim
/// whose balance amount changed after the preparation renders
/// `simulation.divergence` and nothing is minted or sent; a business id
/// outside printable ASCII refuses `validation.business_id_invalid`.
#[tokio::test]
#[serial_test::serial(keyring)]
#[serial_test::serial(clock)]
#[serial_test::serial]
async fn canonical_refusals_reach_the_mcp_result() {
    use stellar_xdr::ReadXdr as _;
    let run = ClassicRun::allowed(Tool::Claim).await;
    let entries = entries_with_claim_amount(&run.f, 11);
    let claim_key = entries
        .iter()
        .find(|entry| {
            matches!(
                stellar_xdr::LedgerEntryData::from_xdr_base64(
                    entry["xdr"].as_str().unwrap(),
                    stellar_xdr::Limits::none(),
                ),
                Ok(stellar_xdr::LedgerEntryData::ClaimableBalance(_))
            )
        })
        .unwrap()["key"]
        .as_str()
        .unwrap()
        .to_owned();
    *run.control.entries.lock().unwrap() = Some(entries.clone());
    *run.oracle_control.entries.lock().unwrap() = Some(entries);
    run.control.ledger_keys.lock().unwrap().clear();
    let signs = stellar_agent_network::signing::envelope_signing::sign_requests_on_this_thread();
    let result = run.commit_with(nonce_free(&run)).await;
    assert_eq!(result["error"]["code"], "simulation.divergence", "{result}");
    assert_eq!(
        run.control.ledger_keys.lock().unwrap().first(),
        Some(&claim_key)
    );
    assert_eq!(
        stellar_agent_network::signing::envelope_signing::sign_requests_on_this_thread(),
        signs,
        "no signature call"
    );
    assert_eq!(
        run.control
            .ledger_keys
            .lock()
            .unwrap()
            .iter()
            .filter(|key| *key == &claim_key)
            .count(),
        1,
        "refused at the first rebuild before resolver reread"
    );
    assert_eq!(run.control.count("sendTransaction"), 0);
    assert!(authorizations(&run.f).is_empty(), "nothing is minted");
    assert_eq!(view(&run).attempts, 0, "no attempt begins");

    // An id that does not parse names no canonical record, so the commit
    // keeps the envelope route, whose business id check refuses it.
    let mut args = run.args.clone();
    args["business_id"] = json!("commande-\u{e9}t\u{e9}");
    let refused = run.commit_with(args).await;
    assert_eq!(
        refused["error"]["code"], "validation.business_id_invalid",
        "{refused}"
    );
}

/// On mainnet a commit without the envelope fields names its record by its
/// business id, so an id that names no canonical record refuses with the
/// id's own code: a missing id `validation.business_id_required`, a malformed
/// one `validation.business_id_invalid`, an id without a record
/// `operation.business_id_mismatch`, and an unreadable window the refusal
/// the envelope route's policy gate gives for it.
#[tokio::test]
#[serial_test::serial(keyring)]
#[serial_test::serial(clock)]
#[serial_test::serial]
async fn nonce_free_commits_resolve_their_business_id() {
    for tool in Tool::ALL {
        let run = ClassicRun::allowed(tool).await;
        if tool == Tool::Claim {
            let mut args = run.args.clone();
            args.as_object_mut().unwrap().remove("balance_id");
            let result = run.commit_raw(args).await.unwrap();
            assert_eq!(result.is_error, Some(true));
            assert_eq!(
                super::common::tests::mainnet::answer_text(&result),
                "stellar_claim_commit: missing fields: balance_id"
            );
        }
        for (id, code) in [
            (None, "validation.business_id_required"),
            (Some("two words"), "validation.business_id_invalid"),
            (Some("no-such-operation"), "operation.business_id_mismatch"),
        ] {
            let mut args = nonce_free(&run);
            match id {
                Some(id) => args["business_id"] = json!(id),
                None => {
                    args.as_object_mut().unwrap().remove("business_id");
                }
            }
            let refused = run.commit_with(args).await;
            assert_eq!(refused["error"]["code"], code, "{tool:?} {id:?}: {refused}");
        }
        std::fs::write(run.f.server.window_store.path(), b"not a window").unwrap();
        let mut full = run.args.clone();
        full["business_id"] = json!("no-such-operation");
        let envelope_route = run.commit_with(full).await;
        assert_eq!(
            envelope_route["error"]["code"], "policy.engine_required",
            "{tool:?}: {envelope_route}"
        );
        let mut args = nonce_free(&run);
        args["business_id"] = json!("no-such-operation");
        let refused = run.commit_with(args).await;
        assert_eq!(
            refused["error"], envelope_route["error"],
            "{tool:?}: the envelope route's refusal: {refused}"
        );
        assert_eq!(run.control.count("sendTransaction"), 0, "{tool:?}");
    }
}

/// A G destination and an M address of it with the ID 0 and with
/// `u64::MAX` are three lasting intents: each preparation stores the
/// destination as supplied under its own digest, and its commit sends to
/// that destination, returns it, and records its hash in the audit leg.
#[tokio::test]
#[serial_test::serial(keyring)]
#[serial_test::serial(clock)]
#[serial_test::serial]
async fn pay_destination_spellings_are_distinct_intents() {
    let mut digests = Vec::new();
    for muxed_id in [None, Some(0), Some(u64::MAX)] {
        let run = ClassicRun::with(
            Tool::Pay,
            |raw| raw,
            |_| {},
            |args| {
                if let Some(id) = muxed_id {
                    let key = stellar_strkey::ed25519::PublicKey::from_string(
                        args["destination"].as_str().unwrap(),
                    )
                    .unwrap()
                    .0;
                    args["destination"] = json!(
                        stellar_strkey::ed25519::MuxedAccount { ed25519: key, id }
                            .to_string()
                            .as_str()
                    );
                }
            },
        )
        .await;
        let destination = run.args["destination"].as_str().unwrap().to_owned();
        let operation = view(&run);
        assert_eq!(operation.slot_kind, SlotKind::Canonical, "{destination}");
        let intent = stored_intent(&run.f.server, &run.args);
        let IntentPayload::Pay {
            destination: stored,
            ..
        } = intent.payload()
        else {
            panic!("a payment intent expected")
        };
        assert_eq!(*stored, destination);
        digests.push(operation.intent_digest);
        let result = run.commit_with(nonce_free(&run)).await;
        assert_eq!(result["ok"], true, "{destination}: {result}");
        assert_eq!(
            result["data"]["destination"], destination,
            "{destination}: {result}"
        );
        let sent = run.control.sent();
        assert_eq!(sent.len(), 1, "{destination}");
        let sent = sent_transaction(&sent[0]);
        let stellar_xdr::OperationBody::Payment(payment) = &sent.operations[0].body else {
            panic!("a payment expected")
        };
        let sent_destination = match &payment.destination {
            stellar_xdr::MuxedAccount::Ed25519(key) => stellar_strkey::ed25519::PublicKey(key.0)
                .to_string()
                .as_str()
                .to_owned(),
            stellar_xdr::MuxedAccount::MuxedEd25519(muxed) => {
                stellar_strkey::ed25519::MuxedAccount {
                    ed25519: muxed.ed25519.0,
                    id: muxed.id,
                }
                .to_string()
                .as_str()
                .to_owned()
            }
        };
        assert_eq!(sent_destination, destination);
        let hash = {
            use sha2::Digest as _;
            stellar_agent_core::hex::encode(&sha2::Sha256::digest(destination.as_bytes()))
        };
        let log = std::fs::read_to_string(&run.f.server.profile.audit_log_path).unwrap();
        assert!(
            log.contains(&format!("\"destination_sha256\":\"{hash}\"")),
            "{destination}: the audit leg records the complete destination's hash"
        );
    }
    digests.sort_unstable();
    digests.dedup();
    assert_eq!(digests.len(), 3, "one intent per spelling");
}

/// The response to one `tools/call` of `name` with `arguments` on a session
/// with a copy of `server`.
async fn transport_call(
    server: &crate::server::WalletServer,
    name: &str,
    arguments: Value,
) -> Value {
    use tokio::io::{AsyncBufReadExt as _, AsyncWriteExt as _};
    let frame = |message: Value| {
        let mut bytes = serde_json::to_vec(&message).unwrap();
        bytes.push(b'\n');
        bytes
    };
    let (client, server_side) = tokio::io::duplex(1 << 20);
    let (read, write) = tokio::io::split(server_side);
    let served = server.clone();
    let session = tokio::spawn(async move {
        let _ = crate::transport::serve_on(
            served,
            crate::transport::BoundedTransport::over(read, write),
        )
        .await;
    });
    let (client_read, mut client_write) = tokio::io::split(client);
    let mut lines = tokio::io::BufReader::new(client_read).lines();
    client_write
        .write_all(&frame(
            json!({ "jsonrpc": "2.0", "id": 1, "method": "initialize",
            "params": { "protocolVersion": "2024-11-05", "capabilities": {},
                "clientInfo": { "name": "canonical-commit", "version": "0" } } }),
        ))
        .await
        .unwrap();
    lines.next_line().await.unwrap().expect("initialize result");
    client_write
        .write_all(&frame(
            json!({ "jsonrpc": "2.0", "method": "notifications/initialized" }),
        ))
        .await
        .unwrap();
    client_write
        .write_all(&frame(
            json!({ "jsonrpc": "2.0", "id": 2, "method": "tools/call",
            "params": { "name": name, "arguments": arguments } }),
        ))
        .await
        .unwrap();
    let response = lines.next_line().await.unwrap().expect("tool response");
    client_write.shutdown().await.unwrap();
    drop(lines);
    session.abort();
    serde_json::from_str(&response).unwrap()
}

/// An envelope record on mainnet keeps the envelope contract. Over the
/// transport, a commit that omits its envelope, protocol nonce or nonce
/// expiry names each missing field. Nothing is sent and the record stays as it
/// was. A present empty envelope refuses `simulation.divergence`, and a
/// present empty nonce or zero expiry the uniform nonce refusal.
#[tokio::test]
#[serial_test::serial(keyring)]
#[serial_test::serial(clock)]
#[serial_test::serial]
async fn envelope_records_keep_the_nonce_contract() {
    for tool in Tool::ALL {
        let run = ClassicRun::new(tool).await.envelope_route();
        // The fixture keeps preparation fields, which the commit refuses.
        let preparation: &[&str] = match tool {
            Tool::Trustline => &["fee", "asset", "limit_stroops"],
            Tool::Pay | Tool::CreateAccount => &["fee"],
            Tool::Claim => &[],
        };
        let mut complete = run.args.clone();
        for name in preparation {
            complete.as_object_mut().unwrap().remove(*name).unwrap();
        }
        // This refusal comes after the arguments decode, so each refusal below
        // is about the omitted field.
        let mut args = complete.clone();
        args["envelope_xdr"] = json!("");
        let response = transport_call(&run.f.server, tool.commit_name(), args).await;
        let result = serde_json::from_value(response["result"].clone()).unwrap();
        assert_eq!(
            crate::tools::common::assert_business_envelope(&result).0,
            "simulation.divergence",
            "{tool:?}"
        );
        assert_eq!(run.control.count("sendTransaction"), 0, "{tool:?}");
        for missing in [
            "nonce",
            "envelope_xdr",
            "expires_at_unix_ms",
            "envelope_xdr, nonce, expires_at_unix_ms",
        ] {
            let mut args = complete.clone();
            for field in missing.split(", ") {
                args.as_object_mut().unwrap().remove(field).unwrap();
            }
            let response = transport_call(&run.f.server, tool.commit_name(), args).await;
            let result = &response["result"];
            assert_eq!(result["isError"], true, "{tool:?} {missing}: {response}");
            assert_eq!(
                result["content"][0]["text"],
                format!("{}: missing fields: {missing}", tool.commit_name()),
                "{tool:?} {missing}: {response}"
            );
            assert_eq!(
                run.control.count("sendTransaction"),
                0,
                "{tool:?} {missing}"
            );
        }
        for (field, value, code) in [
            ("envelope_xdr", json!(""), "simulation.divergence"),
            ("nonce", json!(""), "nonce.expired"),
            ("expires_at_unix_ms", json!(0), "nonce.expired"),
        ] {
            let mut args = run.args.clone();
            args[field] = value;
            let refused = run.commit_with(args).await;
            assert_eq!(
                refused["error"]["code"], code,
                "{tool:?} {field}: {refused}"
            );
            assert_eq!(run.control.count("sendTransaction"), 0, "{tool:?} {field}");
        }
        let id = BusinessId::parse(run.args["business_id"].as_str().unwrap()).unwrap();
        let operation =
            OperationStatus::new(&run.f.server.window_store, run.f.server.security_profile())
                .view(&id)
                .unwrap()
                .unwrap();
        assert_eq!(operation.slot_kind, SlotKind::Envelope, "{tool:?}");
        assert_eq!(operation.attempts, 0, "{tool:?}");
    }
}

/// A fault after the payment's inbox entry is written and before its
/// approval record opens leaves the entry and its recovery binding; after a
/// restart the retried preparation recovers the same approval nonce, opens
/// one record over the canonical slot and adds no entry.
#[tokio::test]
#[serial_test::serial(keyring)]
#[serial_test::serial(clock)]
#[serial_test::serial]
async fn pay_prepare_recovers_its_nonce_after_a_fault_before_the_record_opens() {
    use stellar_agent_network::policy_state::store::commit_faults::{
        COMMIT_FAULT_AFTER_COUNTER, COMMIT_FAULT_AFTER_PREPARED, arm_accounting_fault,
        observe_commit,
    };
    fn nonces(run: &ClassicRun) -> Vec<String> {
        stellar_agent_core::approval::PendingApprovalStore::open(
            run.f
                .server
                .resolve_approval_dir()
                .unwrap()
                .join(format!("{}.toml", run.f.server.profile_name_for_approval())),
        )
        .unwrap()
        .snapshot(stellar_agent_core::timefmt::now_unix_ms().unwrap())
        .into_iter()
        .map(|entry| entry.approval_nonce)
        .collect()
    }
    fn record(
        run: &ClassicRun,
        operation: stellar_agent_network::policy_state::OperationId,
    ) -> Option<stellar_agent_network::policy_state::ApprovalView> {
        ApprovalStatus::new(&run.f.server.window_store, run.f.server.security_profile())
            .find_by_operation(operation)
            .unwrap()
    }
    let mut run = ClassicRun::new(Tool::Pay).await;
    let before = nonces(&run);
    let mut args = Tool::Pay.prepare_args(&run.f);
    args["business_id"] = json!(crate::tools::common::tests::fresh_business_id());
    // The preparation's first commit opens the operation; the fault stops
    // the next one, the approval record's open, before its counter moves.
    let observer = observe_commit(|point| {
        if point == COMMIT_FAULT_AFTER_COUNTER {
            std::mem::forget(arm_accounting_fault(COMMIT_FAULT_AFTER_PREPARED));
        }
    });
    let faulted = wire(&Tool::Pay.prepare(&run.f.server, &args).await);
    drop(observer);
    assert_eq!(
        faulted["error"]["code"], "submission.record_unavailable",
        "{faulted}"
    );
    let id = BusinessId::parse(args["business_id"].as_str().unwrap()).unwrap();
    let operation =
        OperationStatus::new(&run.f.server.window_store, run.f.server.security_profile())
            .view(&id)
            .unwrap()
            .unwrap();
    assert_eq!(operation.slot_kind, SlotKind::Canonical);
    assert!(
        record(&run, operation.operation_id).is_none(),
        "no record opened"
    );
    let after = nonces(&run);
    let [written] = after
        .iter()
        .filter(|nonce| !before.contains(nonce))
        .collect::<Vec<_>>()[..]
    else {
        panic!("one entry outlives the fault: {after:?}")
    };
    let written = written.clone();

    run.restart().unwrap();
    let retried = wire(&Tool::Pay.prepare(&run.f.server, &args).await);
    assert_eq!(retried["ok"], true, "{retried}");
    assert_eq!(
        retried["data"]["approval"]["approval_nonce"], written,
        "the retry recovers the nonce: {retried}"
    );
    let record = record(&run, operation.operation_id).unwrap().record;
    assert_eq!(record.nonce, written);
    assert_eq!(record.subject_kind, SubjectKind::IntentDigest);
    assert_eq!(record.subject, operation.intent_digest);
    assert_eq!(nonces(&run), after, "the retry adds no entry");
}

/// Counterexample C1-C5: for every classic tool, stage a valid canonical record,
/// let entry and rebuild readiness pass with changing valid source account views,
/// then make the primary unhealthy or stale before the last pre-sign readiness
/// observation. Assert the commit refuses with `network.endpoint_not_ready`,
/// runs no final-resolver/signer/send reads, and leaves persisted state without
/// any new attempt, authorization or live hold.
#[tokio::test]
#[serial_test::serial(keyring)]
#[serial_test::serial(clock)]
#[serial_test::serial]
async fn mcp_canonical_rebuild_ready_last_observation_unready_counterexample() {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use stellar_xdr::{LedgerEntryData, Limits, ReadXdr as _, SequenceNumber, WriteXdr as _};

    for tool in Tool::ALL {
        for mode in ["unhealthy", "stale", "ready_control"] {
            let run = ClassicRun::new(tool).await;
            let bid = BusinessId::parse(run.args["business_id"].as_str().unwrap()).unwrap();
            let source_key = stellar_agent_test_support::xdr_fixtures::account_ledger_key_xdr(
                run.f.envelope.source(),
            );
            let before_state = super::common::tests::mainnet::ledger(&run.f);
            let before_audit =
                std::fs::read(&run.f.server.security_profile().audit_log_path).unwrap_or_default();
            run.control.clear();
            run.oracle_control.clear();

            // Mutate source sequence on every source account read while keeping it valid,
            // and trip readiness after the catch-up source read reused by rebuilding,
            // before the final pre-sign readiness check in submission_record.
            let source_reads = Arc::new(AtomicUsize::new(0));
            let base_entries = fixture_entries(&run.f);
            let control = Arc::clone(&run.control);
            let oracle_control = Arc::clone(&run.oracle_control);
            let source_key_for_hook = source_key.clone();
            let reads_for_hook = Arc::clone(&source_reads);
            *run.control.on_request_body.lock().unwrap() = Some(Arc::new(move |method, body| {
                if method == "getLedgerEntries"
                    && body["params"]["keys"].as_array().is_some_and(|keys| {
                        keys.iter()
                            .any(|k| k.as_str() == Some(&source_key_for_hook))
                    })
                {
                    let n = reads_for_hook.fetch_add(1, Ordering::SeqCst) + 1;
                    let mut updated = base_entries.clone();
                    for entry in &mut updated {
                        if entry["key"].as_str() == Some(&source_key_for_hook) {
                            let mut data = LedgerEntryData::from_xdr_base64(
                                entry["xdr"].as_str().unwrap(),
                                Limits::none(),
                            )
                            .unwrap();
                            if let LedgerEntryData::Account(ref mut account) = data {
                                account.seq_num = SequenceNumber(10 + i64::try_from(n).unwrap());
                                entry["xdr"] = data.to_xdr_base64(Limits::none()).unwrap().into();
                            }
                        }
                    }
                    *oracle_control.entries.lock().unwrap() = Some(updated.clone());
                    *control.entries.lock().unwrap() = Some(updated);
                    if n == 1 {
                        match mode {
                            "unhealthy" => control.unhealthy.store(true, Ordering::SeqCst),
                            "stale" => control.stale_close_age_secs.store(120, Ordering::SeqCst),
                            _ => {}
                        }
                    }
                }
            }));

            let result = run.commit_with(nonce_free(&run)).await;
            if mode == "ready_control" {
                assert_eq!(result["ok"], true, "{tool:?} ready control: {result}");
                assert_eq!(run.control.count("sendTransaction"), 1, "{tool:?}");
                assert!(
                    source_reads.load(Ordering::SeqCst) >= 2,
                    "{tool:?}: catch-up + resolver reads"
                );
                continue;
            }
            assert_eq!(result["ok"], false, "{tool:?} {mode}: {result}");
            assert_eq!(
                result["error"]["code"], "network.endpoint_not_ready",
                "{tool:?} {mode}: {result}"
            );
            // The catch-up source view was reused; the final resolver did not read.
            assert_eq!(
                source_reads.load(Ordering::SeqCst),
                1,
                "{tool:?} {mode}: no final-resolver account read after late readiness refusal (methods: {:?})",
                run.control.methods()
            );
            assert_eq!(run.seed_reads(), 0, "{tool:?} {mode}: zero signer reads");
            assert_eq!(
                run.control.count("sendTransaction"),
                0,
                "{tool:?} {mode}: zero sends"
            );
            assert!(
                authorizations(&run.f).is_empty(),
                "{tool:?} {mode}: no authorization minted"
            );
            let op =
                OperationStatus::new(&run.f.server.window_store, run.f.server.security_profile())
                    .view(&bid)
                    .unwrap()
                    .unwrap();
            assert_eq!(op.attempts, 0, "{tool:?} {mode}: no attempt opened");
            assert_eq!(
                super::common::tests::mainnet::ledger(&run.f),
                before_state,
                "{tool:?} {mode}: persisted window/operation state unchanged"
            );
            assert_eq!(
                std::fs::read(&run.f.server.security_profile().audit_log_path).unwrap_or_default(),
                before_audit,
                "{tool:?} {mode}: audit log unchanged"
            );
        }
    }
}

/// Rule 2 MCP classic matrix: for all four tools on both envelope and canonical
/// commit routes, failing the final pre-sign readiness check refuses with
/// `network.endpoint_not_ready` before the final resolver, signing, or sending,
/// leaving persisted state unchanged without live holds. Separately, a stalled
/// MCP oracle during `submission_observation` is bounded to at most 2 seconds
/// and half the remaining authority lifetime, follows minting and precedes
/// signature attachment, and retains absent optional provenance without
/// turning into a readiness failure. Every run stands on a frozen wallet
/// clock and a held Tokio clock, which only the stalled-oracle driver moves,
/// so the oracle span is measured on the clock its bound reads.
#[tokio::test(flavor = "current_thread", start_paused = true)]
#[serial_test::serial(keyring)]
#[serial_test::serial(clock)]
#[serial_test::serial]
async fn mcp_classic_late_readiness_failure_blocks_signing() {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::time::Duration;
    use stellar_agent_test_support::timing::{
        ClockHold, HANG_LIMIT, Probe, drive_call, wait_until,
    };

    /// How far the driver moves the clock at once. The measured end of the
    /// oracle read can lie this much past its limit, so the step is small beside
    /// the limits of 1 and 2 seconds.
    const DRIVER_STEP: Duration = Duration::from_millis(10);

    let _hold = ClockHold::new();

    // 1. Both envelope and canonical commit routes fail final pre-sign readiness.
    for tool in Tool::ALL {
        for route in ["envelope", "canonical"] {
            for mode in ["unhealthy", "stale"] {
                let now_ms = stellar_agent_core::timefmt::now_unix_ms().unwrap();
                let _wall = frozen_wallet_clock(now_ms);
                let run = if route == "envelope" {
                    ClassicRun::new(tool).await.envelope_route()
                } else {
                    ClassicRun::new(tool).await
                };
                let bid = BusinessId::parse(run.args["business_id"].as_str().unwrap()).unwrap();
                let before_state = super::common::tests::mainnet::ledger(&run.f);
                let before_audit = std::fs::read(&run.f.server.security_profile().audit_log_path)
                    .unwrap_or_default();
                run.control.clear();
                run.oracle_control.clear();

                // Let entry readiness (and canonical rebuild readiness, if any) pass,
                // then trigger the fault on the exact `getHealth` request of the late
                // pre-sign gate in `submission_record.rs` (2nd getHealth on envelope,
                // 3rd on canonical). Because `on_request` runs before the answer is
                // constructed, flipping `unhealthy` fails that `getHealth` immediately
                // while flipping `stale_close_age_secs` fails its paired `getLedgers`.
                let health_seen = Arc::new(AtomicUsize::new(0));
                let target_health = if route == "envelope" { 2 } else { 3 };
                let control = Arc::clone(&run.control);
                let seen_hook = Arc::clone(&health_seen);
                run.control.on_request(move |method| {
                    if method == "getHealth" {
                        let n = seen_hook.fetch_add(1, Ordering::SeqCst) + 1;
                        if n == target_health {
                            match mode {
                                "unhealthy" => control.unhealthy.store(true, Ordering::SeqCst),
                                "stale" => {
                                    control.stale_close_age_secs.store(120, Ordering::SeqCst)
                                }
                                _ => {}
                            }
                        }
                    }
                });

                let result = if route == "envelope" {
                    run.commit().await
                } else {
                    run.commit_with(nonce_free(&run)).await
                };
                assert_eq!(result["ok"], false, "{tool:?} {route} {mode}: {result}");
                assert_eq!(
                    result["error"]["code"], "network.endpoint_not_ready",
                    "{tool:?} {route} {mode}: {result}"
                );
                let methods = run.control.methods();
                assert_eq!(
                    run.control.count("getHealth"),
                    target_health,
                    "{tool:?} {route} {mode}: must reach the late pre-sign gate: {methods:?}"
                );
                let expected_ledgers = if mode == "stale" {
                    target_health
                } else {
                    target_health - 1
                };
                assert_eq!(
                    run.control.count("getLedgers"),
                    expected_ledgers,
                    "{tool:?} {route} {mode}: entry/rebuild ledgers passed and late gate refused: {methods:?}"
                );
                let late_health_pos = methods
                    .iter()
                    .rposition(|m| m == "getHealth")
                    .expect("late getHealth recorded");
                assert!(
                    methods[..late_health_pos]
                        .iter()
                        .any(|m| m == "getLedgerEntries"),
                    "{tool:?} {route} {mode}: commit reads preceded the late gate: {methods:?}"
                );
                assert!(
                    !methods[late_health_pos..]
                        .iter()
                        .any(|m| m == "getLedgerEntries" || m == "sendTransaction"),
                    "{tool:?} {route} {mode}: zero resolver reads or sends after late gate: {methods:?}"
                );
                assert_eq!(
                    run.seed_reads(),
                    0,
                    "{tool:?} {route} {mode}: zero signer reads"
                );
                assert_eq!(
                    run.control.count("sendTransaction"),
                    0,
                    "{tool:?} {route} {mode}: zero sends"
                );
                assert!(
                    authorizations(&run.f).is_empty(),
                    "{tool:?} {route} {mode}: no authorization minted"
                );
                let op = OperationStatus::new(
                    &run.f.server.window_store,
                    run.f.server.security_profile(),
                )
                .view(&bid)
                .unwrap()
                .unwrap();
                assert_eq!(
                    op.operation_id,
                    run.operation_id(),
                    "{tool:?} {route} {mode}: original operation id retained"
                );
                assert_eq!(op.attempts, 0, "{tool:?} {route} {mode}: no attempt opened");
                let retained_approval = super::common::tests::mainnet::stored_approval(
                    &run.f,
                    &run.entry.approval_nonce,
                )
                .expect("prepared approval retained");
                assert!(
                    !super::common::tests::mainnet::is_consumed(&retained_approval),
                    "{tool:?} {route} {mode}: approval {} stays unconsumed",
                    run.entry.approval_nonce
                );
                assert_eq!(
                    super::common::tests::mainnet::ledger(&run.f),
                    before_state,
                    "{tool:?} {route} {mode}: persisted state unchanged"
                );
                assert_eq!(
                    std::fs::read(&run.f.server.security_profile().audit_log_path)
                        .unwrap_or_default(),
                    before_audit,
                    "{tool:?} {route} {mode}: audit log unchanged"
                );
            }
        }
    }

    // 2. Stalled MCP oracle during submission_observation ends at its limit: the
    // fixed cap of 2 s at a lifetime of 60 s, and half of the remaining lifetime at
    // one of 2 s. It follows mint and precedes signing, and keeps absent optional
    // provenance without failing the commit.
    // Measure the observation span directly (from oracle `getLatestLedger` arrival
    // to signing seed read, which immediately follows `submission_observation`),
    // isolating the oracle bound from unrelated debug-build commit overhead.
    // Both instants are read on the held Tokio clock of this runtime, which
    // the driver moves by `DRIVER_STEP` only once the stalled read has arrived
    // and the commit waits, so the span is the time the bound let pass. The
    // seed read runs on a blocking thread while the clock still moves, so its
    // instant is the last wake of the commit before it.
    // The oracle's answer comes `HANG_LIMIT` of real time after the request, later
    // than the commit may run.
    let runtime = tokio::runtime::Handle::current();
    for (ttl_secs, oracle_limit) in [
        (60_u64, Duration::from_secs(2)),
        (2_u64, Duration::from_secs(1)),
    ] {
        let now_ms = stellar_agent_core::timefmt::now_unix_ms().unwrap();
        let _wall = frozen_wallet_clock(now_ms);
        let run = ClassicRun::with(
            Tool::Pay,
            move |raw| {
                raw.replace(
                    "authorization_ttl_seconds = 60",
                    &format!("authorization_ttl_seconds = {ttl_secs}"),
                )
            },
            |_| {},
            |_| {},
        )
        .await;
        run.control.clear();
        run.oracle_control.clear();
        let saw_auth_at_oracle = Arc::new(AtomicBool::new(false));
        let seed_zero_at_oracle = Arc::new(AtomicBool::new(false));
        let oracle_started = Arc::new(std::sync::Mutex::new(None::<tokio::time::Instant>));
        let oracle_finished = Arc::new(std::sync::Mutex::new(None::<tokio::time::Instant>));
        let saw_auth_hook = Arc::clone(&saw_auth_at_oracle);
        let seed_hook = Arc::clone(&seed_zero_at_oracle);
        let started_hook = Arc::clone(&oracle_started);
        let finished_hook = Arc::clone(&oracle_finished);
        let commit_probe = Arc::new(std::sync::Mutex::new(None::<Probe>));
        let (probe_hook, probe_slot) = (Arc::clone(&commit_probe), commit_probe);
        let started_runtime = runtime.clone();
        let state_path = run.f.server.window_store.path().to_path_buf();
        let seed_reads = Arc::clone(&run.f.seed_reads);
        run.oracle_control.latest_ledger_delay_ms.store(
            u64::try_from(HANG_LIMIT.as_millis()).unwrap(),
            Ordering::SeqCst,
        );
        run.oracle_control.on_request(move |method| {
            if method == "getLatestLedger" {
                // The responder thread reads the test runtime's held clock.
                let _runtime = started_runtime.enter();
                *started_hook.lock().unwrap() = Some(tokio::time::Instant::now());
                // Observation runs AFTER mint_authorization and BEFORE signature attachment.
                let ledger_json = std::fs::read(&state_path)
                    .ok()
                    .and_then(|bytes| serde_json::from_slice::<Value>(&bytes[32..]).ok());
                let has_auth = ledger_json
                    .as_ref()
                    .and_then(|v| v["authorizations"].as_array())
                    .is_some_and(|recs| !recs.is_empty());
                saw_auth_hook.store(has_auth, Ordering::SeqCst);
                seed_hook.store(seed_reads.load(Ordering::SeqCst) == 0, Ordering::SeqCst);
            }
        });
        super::common::tests::mainnet::observe(&run.f.on_seed_read, move || {
            let probe = probe_hook.lock().unwrap();
            let woken = probe.as_ref().and_then(|probe| probe.wakes().pop());
            let mut finished = finished_hook.lock().unwrap();
            *finished = finished.or(woken);
        });

        let (arrived_at, signed_at) = (Arc::clone(&oracle_started), Arc::clone(&oracle_finished));
        let result = drive_call(run.commit_with(nonce_free(&run)), |probe| async move {
            *probe_slot.lock().unwrap() = Some(probe.clone());
            let signed = || signed_at.lock().unwrap().is_some();
            wait_until("the stalled oracle read arrives", || {
                arrived_at.lock().unwrap().is_some()
            })
            .await;
            while !signed() && !probe.finished() {
                wait_until("the commit waits or signs", || {
                    probe.parked() || probe.finished() || signed()
                })
                .await;
                if !signed() && !probe.finished() {
                    tokio::time::advance(DRIVER_STEP).await;
                }
            }
        })
        .await;
        assert_eq!(
            result["ok"], true,
            "stalled oracle ttl={ttl_secs}s must keep commit succeeding: {result}"
        );
        let started = oracle_started
            .lock()
            .unwrap()
            .expect("oracle getLatestLedger ran");
        let finished = oracle_finished
            .lock()
            .unwrap()
            .expect("signing seed read ran after observation");
        let oracle_elapsed = finished.duration_since(started);
        assert!(
            (oracle_limit..=oracle_limit + DRIVER_STEP).contains(&oracle_elapsed),
            "stalled oracle observation ttl={ttl_secs}s took {oracle_elapsed:?}, limit {oracle_limit:?}"
        );
        assert!(
            saw_auth_at_oracle.load(Ordering::SeqCst),
            "oracle observation must follow authorization mint (ttl={ttl_secs}s)"
        );
        assert!(
            seed_zero_at_oracle.load(Ordering::SeqCst),
            "oracle observation must precede signature attachment (ttl={ttl_secs}s)"
        );
        let state = super::common::tests::mainnet::ledger(&run.f).unwrap();
        assert!(
            state["operations"]["records"][0]["attempts"][0]["pre_exposure_ledger"].is_null(),
            "stalled oracle retains absent optional provenance (ttl={ttl_secs}s): {state}"
        );
        assert_eq!(
            state["last_observation"]["ledger"], 100,
            "primary readiness observation still persisted (ttl={ttl_secs}s)"
        );
        assert_eq!(run.seed_reads(), 1, "ttl={ttl_secs}s signed once");
        assert_eq!(
            run.control.count("sendTransaction"),
            1,
            "ttl={ttl_secs}s sent once"
        );
    }
}

#[tokio::test]
#[serial_test::serial(keyring)]
#[serial_test::serial]
async fn canonical_pay_prepare_clock_failure_is_business_wallet_clock_error() {
    use super::common::tests::mainnet::{classic_policy, mount_rpc, routed_fixture_with};
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    // The canonical Mainnet `stellar_pay` preparation makes six primary RPCs;
    // the last is the destination's memo read. After it, the wall clock is read
    // first by `PayPreparation::assemble` for the protected deadline, then by
    // the canonical preparation's deadline cap. Failing only the second read
    // reaches the cap clock with assembly already succeeded.
    const RPCS: usize = 6;
    const CAP_READ: usize = 1;
    for fail in [false, true] {
        let primary = wiremock::MockServer::start().await;
        let oracle = wiremock::MockServer::start().await;
        let f = routed_fixture_with(|raw| classic_policy(&raw), |_| {}, &primary, &oracle);
        let control = mount_rpc(&f, &primary).await;
        let oracle_control = mount_rpc(&f, &oracle).await;
        let args = Tool::Pay.prepare_args(&f);
        let reads = Arc::new(AtomicUsize::new(0));
        let armed_at = Arc::new(AtomicUsize::new(usize::MAX));
        let rpcs = Arc::new(AtomicUsize::new(0));
        {
            let (reads, armed_at, rpcs) =
                (Arc::clone(&reads), Arc::clone(&armed_at), Arc::clone(&rpcs));
            control.on_request(move |_method| {
                if rpcs.fetch_add(1, Ordering::SeqCst) + 1 == RPCS {
                    armed_at.store(reads.load(Ordering::SeqCst), Ordering::SeqCst);
                }
            });
        }
        let clock_reads = Arc::clone(&reads);
        let clock_armed = Arc::clone(&armed_at);
        // The override is thread-local: it reaches this handler's reads and
        // leaves the RPC responders' clocks alone.
        let _clock = stellar_agent_core::timefmt::test_clock::install(Arc::new(
            stellar_agent_core::timefmt::MockClock::new(move || {
                let n = clock_reads.fetch_add(1, Ordering::SeqCst);
                let armed = clock_armed.load(Ordering::SeqCst);
                if fail && armed != usize::MAX && n == armed + CAP_READ {
                    return Err(
                        stellar_agent_core::wallet::WalletLifecycleError::ClockError {
                            detail: "cap clock unavailable".to_owned(),
                            source: None,
                        },
                    );
                }
                let since = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap();
                Ok(u64::try_from(since.as_millis()).unwrap())
            }),
        ));
        let answer = Tool::Pay.prepare_result(&f.server, &args).await;
        assert!(
            answer.is_ok(),
            "fail={fail}: a tool result, not a protocol error: {answer:?}"
        );
        let result = wire(&answer.unwrap());
        assert_eq!(
            control.count("getLedgerEntries"),
            3,
            "fail={fail}: {result}"
        );
        assert_eq!(rpcs.load(Ordering::SeqCst), RPCS, "fail={fail}: {result}");
        let id = BusinessId::parse(args["business_id"].as_str().unwrap()).unwrap();
        let record = OperationStatus::new(&f.server.window_store, f.server.security_profile())
            .view(&id)
            .unwrap();
        if !fail {
            assert_eq!(result["ok"], true, "control: {result}");
            assert_eq!(record.unwrap().slot_kind, SlotKind::Canonical, "control");
            continue;
        }
        assert_eq!(result["ok"], false, "{result}");
        assert_eq!(result["error"]["code"], "wallet.clock_error", "{result}");
        let armed = armed_at.load(Ordering::SeqCst);
        assert_eq!(
            reads.load(Ordering::SeqCst),
            armed + CAP_READ + 1,
            "the failing cap read is the last clock read: {result}"
        );
        assert!(record.is_none(), "no record opens: {record:?}");
        assert!(
            f.server.prepared_payments.lock().await.is_empty(),
            "no prepared publication"
        );
        assert_eq!(f.seed_reads.load(Ordering::SeqCst), 0, "no signer read");
        assert_eq!(control.count("sendTransaction"), 0, "no send");
        assert!(oracle_control.methods().is_empty(), "no oracle read");
    }
}

pub(super) fn assert_resigned(result: &Value) {
    assert_eq!(
        result["error"]["code"], "operation.policy_resigned",
        "{result}"
    );
    assert_eq!(
        result["error"]["message"],
        "the rules were signed again after this action was prepared, so it can no longer be sent; prepare it again with another business_id"
    );
}

/// Only the untouched payment may suggest a new ID, even if the first
/// payment's attempt was later proved absent.
async fn check_resigned_payments(run: &mut ClassicRun, waiting: Value) {
    use super::common::tests::mainnet::require_approval_rules;
    use super::presence_tests::durable_gate::{assert_revoked, revoke};

    // Keep consent open across the two policy changes on the fixture clock.
    const TTL_SECS: i64 = 600;
    let review = require_approval_rules(
        &run.f.raw.replace("sequence = 7", "sequence = 8"),
        &[Tool::Pay.prepare_name(), Tool::Pay.commit_name()],
        TTL_SECS,
    );
    Fixture::write_policy(&review);
    run.restart().unwrap();
    let revoked = Tool::Pay.prepare_args(&run.f);
    let prepared = wire(&Tool::Pay.prepare(&run.f.server, &revoked).await);
    assert_eq!(prepared["ok"], true, "{prepared}");
    let nonce = prepared["data"]["approval"]["approval_nonce"]
        .as_str()
        .unwrap();
    revoke(&run.f, nonce);

    Fixture::write_policy(&run.f.raw.replace("sequence = 7", "sequence = 9"));
    run.restart().unwrap();
    let mut attempted = Tool::Pay.prepare_args(&run.f);
    attempted["business_id"] = run.args["business_id"].clone();
    for args in [&attempted, &waiting, &revoked] {
        let prepared = wire(&Tool::Pay.prepare(&run.f.server, args).await);
        let committed = run.commit_with(args.clone()).await;
        for result in [prepared, committed] {
            if args["business_id"] == run.args["business_id"] {
                assert_eq!(
                    result["error"]["code"], "operation.business_id_conflict",
                    "{result}"
                );
                assert!(
                    result["error"]["message"]
                        .as_str()
                        .unwrap()
                        .contains("check the status"),
                    "{result}"
                );
            } else if args["business_id"] == revoked["business_id"] {
                assert_revoked(&result);
            } else {
                assert_resigned(&result);
            }
        }
        assert_eq!(run.control.count("sendTransaction"), 0);
    }
}

#[tokio::test]
#[serial_test::serial(keyring)]
#[serial_test::serial(clock)]
#[serial_test::serial]
async fn a_resigned_policy_preserves_the_non_inclusion_warning() {
    let _wall = frozen_wallet_clock(stellar_agent_core::timefmt::now_unix_ms().unwrap());
    let mut run = ClassicRun::allowed(Tool::Pay).await;
    let waiting = Tool::Pay.prepare_args(&run.f);
    let prepared = wire(&Tool::Pay.prepare(&run.f.server, &waiting).await);
    assert_eq!(prepared["ok"], true, "{prepared}");
    let first = run.commit_with(nonce_free(&run)).await;
    assert_eq!(first["ok"], true, "{first}");
    let _clock = decide_non_inclusion(&run, Tool::Pay, "before signing again").await;
    check_resigned_payments(&mut run, waiting).await;
}

/// Binds a different signer and reloads the server with the saved profile.
pub(super) fn replace_signer(run: &mut ClassicRun) -> String {
    use stellar_agent_core::profile::loader::{default_profile_dir, save_to_dir};
    // Distinct from the account that prepared the payment or claim.
    const REPLACEMENT_SEED: [u8; 32] = [9; 32];
    let new = stellar_agent_test_support::signed_envelope::account_id_for_seed(REPLACEMENT_SEED);
    let name = run.f.server.profile_name_for_approval();
    let profile = std::sync::Arc::make_mut(&mut run.f.server.profile);
    profile.mcp_signer_default.account.clone_from(&new);
    Fixture::bind_signer(profile, REPLACEMENT_SEED);
    save_to_dir(&name, profile, &default_profile_dir().unwrap()).unwrap();
    run.restart().unwrap();
    new
}

#[tokio::test]
#[serial_test::serial(keyring)]
#[serial_test::serial(clock)]
#[serial_test::serial]
async fn prepare_and_commit_after_signer_change_name_the_new_account() {
    for tool in [Tool::Pay, Tool::Claim] {
        let mut run = ClassicRun::new(tool).await;
        let new = replace_signer(&mut run);
        let check = |result: Value| {
            assert_eq!(
                result["error"]["code"], "auth.enrolled_signer_mismatch",
                "{tool:?}: {result}"
            );
            assert!(
                result["error"]["message"].as_str().unwrap().contains(&new),
                "{result}"
            );
        };
        let before = super::common::tests::mainnet::ledger(&run.f);
        check(wire(
            &tool
                .prepare(&run.f.server, &tool.prepare_args(&run.f))
                .await,
        ));
        let mut args = nonce_free(&run);
        check(run.commit_with(args.clone()).await);
        if tool == Tool::Claim {
            args.as_object_mut().unwrap().remove("source_account");
        } else {
            args["source"] = json!(new);
        }
        check(run.commit_with(args).await);
        assert_eq!(super::common::tests::mainnet::ledger(&run.f), before);
        assert_eq!(run.seed_reads(), 0);
    }
}

/// A canonical record whose stored intent names another policy digest refuses
/// at the record lookup, after the identity probe and before the rebuild's
/// readiness and account reads: zero `getHealth`, `getLedgers` and
/// `getLedgerEntries` calls, no oracle call, no signer read and no write.
#[tokio::test]
#[serial_test::serial(keyring)]
#[serial_test::serial(clock)]
#[serial_test::serial]
async fn canonical_commit_under_a_stale_policy_digest_reads_nothing() {
    for tool in Tool::ALL {
        let mut run = ClassicRun::new(tool).await;
        Fixture::write_policy(&run.f.raw.replace("sequence = 7", "sequence = 8"));
        run.restart().unwrap();
        let before = super::common::tests::mainnet::ledger(&run.f);
        let mut retry = tool.prepare_args(&run.f);
        retry["business_id"] = run.args["business_id"].clone();
        if tool == Tool::Pay {
            retry["amount_in_stroops"] = json!("11");
        }
        let prepared = wire(&tool.prepare(&run.f.server, &retry).await);
        assert_resigned(&prepared);
        let result = run.commit_with(nonce_free(&run)).await;
        assert_resigned(&result);
        assert_eq!(
            run.control.count("getNetwork"),
            1,
            "{tool:?}: the identity probe precedes the lookup: {:?}",
            run.control.methods()
        );
        for method in ["getHealth", "getLedgers", "getLedgerEntries"] {
            assert_eq!(
                run.control.count(method),
                0,
                "{tool:?}: no {method} before the stale intent refuses: {:?}",
                run.control.methods()
            );
        }
        assert!(
            run.oracle_control.methods().is_empty(),
            "{tool:?}: no oracle read: {:?}",
            run.oracle_control.methods()
        );
        assert_eq!(run.seed_reads(), 0, "{tool:?}: zero signer reads");
        assert!(authorizations(&run.f).is_empty(), "{tool:?}: no mint");
        assert_eq!(
            super::common::tests::mainnet::ledger(&run.f),
            before,
            "{tool:?}: no write"
        );
    }
}

/// The publication, audit and authority barriers keep their place on every
/// direct canonical commit the rebuild changed: a dropped consent row refuses
/// `approval.consent_undelivered` naming the row, an unavailable audit chain
/// key refuses `audit.chain_key_unavailable`, both before any signing-key
/// read, send or mint, while the delivered control signs once; a consumed
/// authority never signs again.
#[tokio::test]
#[serial_test::serial(keyring)]
#[serial_test::serial(clock)]
#[serial_test::serial]
async fn canonical_mint_preserves_delivery_readiness_and_entry_order() {
    use stellar_agent_network::checked::CheckedConsumer;
    use stellar_agent_network::policy_state::approvals::ConsentEvidenceEnforcementGuard;
    let sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
    let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(sandbox.path());
    for tool in Tool::ALL {
        let consumer = match tool {
            Tool::Pay => CheckedConsumer::McpPay,
            Tool::CreateAccount => CheckedConsumer::McpCreateAccount,
            Tool::Claim => CheckedConsumer::McpClaim,
            Tool::Trustline => CheckedConsumer::McpTrustline,
        };
        let kind = stellar_agent_network::checked::resolve::classic_consumer_tools(consumer)
            .unwrap()
            .approved_kind;
        for dropped in [true, false] {
            let run = ClassicRun::unconsented(tool).await;
            let row = run.canonical_delivery_fixture(true, dropped).unwrap();
            let name = run.f.server.profile_name_for_approval();
            let _enforced = ConsentEvidenceEnforcementGuard::new(&name, kind);
            let result = run.commit_with(nonce_free(&run)).await;
            if dropped {
                assert_eq!(
                    result["error"]["code"], "approval.consent_undelivered",
                    "{tool:?}: {result}"
                );
                assert!(
                    result["error"]["message"]
                        .as_str()
                        .unwrap()
                        .contains(&format!(
                            "generation {}, row {}",
                            row.generation(),
                            row.sequence()
                        )),
                    "{tool:?}: {result}"
                );
                assert_eq!(run.seed_reads(), 0, "{tool:?}: dropped signs nothing");
                assert!(
                    run.control.sent().is_empty(),
                    "{tool:?}: dropped sends nothing"
                );
                assert!(
                    authorizations(&run.f).is_empty(),
                    "{tool:?}: dropped mints nothing"
                );
            } else {
                assert_eq!(result["ok"], true, "{tool:?}: delivered: {result}");
                assert_eq!(run.control.count("sendTransaction"), 1, "{tool:?}");
            }
        }
        // The envelope route keeps the same delivery barrier for an
        // inbox-attested envelope approval.
        let run = ClassicRun::unconsented(tool)
            .await
            .envelope_route_unconsented();
        let reference = run.delivery_fixture(true, true).unwrap();
        let name = run.f.server.profile_name_for_approval();
        let enforced = ConsentEvidenceEnforcementGuard::new(&name, kind);
        let result = run.commit().await;
        assert_eq!(
            result["error"]["code"], "approval.consent_undelivered",
            "{tool:?} envelope: {result}"
        );
        assert!(
            result["error"]["message"]
                .as_str()
                .unwrap()
                .contains(&format!(
                    "generation {}, row {}",
                    reference.generation(),
                    reference.sequence()
                )),
            "{tool:?} envelope: {result}"
        );
        assert_eq!(run.seed_reads(), 0, "{tool:?} envelope: signs nothing");
        assert!(
            run.control.sent().is_empty(),
            "{tool:?} envelope: sends nothing"
        );
        assert!(
            authorizations(&run.f).is_empty(),
            "{tool:?} envelope: mints nothing"
        );
        drop(enforced);
        let run = ClassicRun::new(tool).await;
        stellar_agent_core::audit_log::AuditWriterRegistry::remove_for_test("operator");
        let key = &run.f.server.security_profile().audit_log_hash_chain_key_id;
        keyring_core::Entry::new(&key.service, &key.account)
            .unwrap()
            .delete_credential()
            .unwrap();
        let result = run.commit_with(nonce_free(&run)).await;
        assert_eq!(
            result["error"]["code"], "audit.chain_key_unavailable",
            "{tool:?}: {result}"
        );
        assert_eq!(run.seed_reads(), 0, "{tool:?}: audit failure signs nothing");
        assert!(
            run.control.sent().is_empty(),
            "{tool:?}: audit failure sends nothing"
        );
        assert!(
            authorizations(&run.f).is_empty(),
            "{tool:?}: audit failure mints nothing"
        );
        let run = ClassicRun::new(tool).await;
        let first = run.commit_with(nonce_free(&run)).await;
        assert_eq!(first["ok"], true, "{tool:?}: {first}");
        let seeds = run.seed_reads();
        let minted = authorizations(&run.f).len();
        let again = run.commit_with(nonce_free(&run)).await;
        assert_eq!(again["data"]["status"], "replayed", "{tool:?}: {again}");
        assert_eq!(
            again["data"]["operation"]["state"], "sent_outcome_unknown",
            "{tool:?}: {again}"
        );
        assert_eq!(
            run.seed_reads(),
            seeds,
            "{tool:?}: a consumed authority signs nothing"
        );
        assert!(
            run.control.sent().is_empty(),
            "{tool:?}: a consumed authority sends nothing"
        );
        assert_eq!(
            authorizations(&run.f).len(),
            minted,
            "{tool:?}: no second mint"
        );
    }
}

/// The remaining publication, audit-time and order barriers of a direct
/// canonical commit: unusable consent evidence, a recorded audit time ahead
/// of the wallet clock, a decision time past the approval's end, and a
/// readiness failure paired with a source-read failure. Each refuses with its
/// predecessor's code before any signing-key read, send or mint.
#[tokio::test]
#[serial_test::serial(keyring)]
#[serial_test::serial(clock)]
#[serial_test::serial]
async fn canonical_mint_fault_barriers_precede_signing() {
    use stellar_agent_network::checked::CheckedConsumer;
    use stellar_agent_network::policy_state::approvals::ConsentEvidenceEnforcementGuard;
    let sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
    let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(sandbox.path());
    for tool in Tool::ALL {
        let consumer = match tool {
            Tool::Pay => CheckedConsumer::McpPay,
            Tool::CreateAccount => CheckedConsumer::McpCreateAccount,
            Tool::Claim => CheckedConsumer::McpClaim,
            Tool::Trustline => CheckedConsumer::McpTrustline,
        };
        let kind = stellar_agent_network::checked::resolve::classic_consumer_tools(consumer)
            .unwrap()
            .approved_kind;
        for case in ["orphan", "future_audit", "past_end", "ready_before_source"] {
            let run = if case == "orphan" {
                ClassicRun::unconsented(tool).await
            } else {
                ClassicRun::new(tool).await
            };
            let name = run.f.server.profile_name_for_approval();
            let mut guards = Vec::new();
            let mut clocks = Vec::new();
            let mut authorization_clocks = Vec::new();
            let now = stellar_agent_core::timefmt::now_unix_ms().unwrap();
            match case {
                "orphan" => {
                    run.canonical_delivery_fixture(true, false).unwrap();
                    guards.push(ConsentEvidenceEnforcementGuard::new(&name, kind));
                    let profile = run.f.server.security_profile();
                    for suffix in [".outbox.evidence.0", ".outbox.evidence.1"] {
                        let mut path = profile.audit_log_path.as_os_str().to_os_string();
                        path.push(suffix);
                        std::fs::write(std::path::PathBuf::from(path), b"invalid image").unwrap();
                    }
                }
                "future_audit" => clocks.push(frozen_wallet_clock(now - 3_600_000)),
                "past_end" => {
                    clocks.push(frozen_wallet_clock(now + 700_000));
                    authorization_clocks.push(move_authorization_clock(&run, now + 700_000));
                }
                "ready_before_source" => {
                    run.control
                        .unhealthy
                        .store(true, std::sync::atomic::Ordering::SeqCst);
                    *run.control.refused_key.lock().unwrap() = Some((
                        stellar_agent_test_support::xdr_fixtures::account_ledger_key_xdr(
                            run.f.envelope.source(),
                        ),
                        500,
                    ));
                }
                _ => unreachable!(),
            }
            let result = run.commit_with(nonce_free(&run)).await;
            match case {
                "orphan" => assert_eq!(
                    result["error"]["code"], "audit.outbox_evidence_unusable",
                    "{tool:?} {case}: {result}"
                ),
                // Consent recorded after the wallet clock's instant is not
                // yet valid evidence.
                "future_audit" => assert_eq!(
                    result["error"]["code"], "policy.approval_required",
                    "{tool:?} {case}: {result}"
                ),
                // The record expired with its approval; the commit answers
                // the stored state and renews nothing.
                "past_end" => {
                    assert_eq!(result["data"]["status"], "replayed", "{tool:?}: {result}");
                    assert_eq!(
                        result["data"]["operation"]["state"], "expired",
                        "{tool:?}: {result}"
                    );
                    assert_eq!(result["data"]["next"], "none", "{tool:?}: {result}");
                }
                // Readiness precedes the source read.
                "ready_before_source" => assert_eq!(
                    result["error"]["code"], "network.endpoint_not_ready",
                    "{tool:?} {case}: {result}"
                ),
                _ => unreachable!(),
            }
            assert_eq!(run.seed_reads(), 0, "{tool:?} {case}: no signer read");
            assert!(
                run.control.sent().is_empty(),
                "{tool:?} {case}: nothing sent"
            );
            assert!(
                authorizations(&run.f).is_empty(),
                "{tool:?} {case}: no mint"
            );
            drop(authorization_clocks);
            drop(clocks);
            drop(guards);
        }
    }
}
