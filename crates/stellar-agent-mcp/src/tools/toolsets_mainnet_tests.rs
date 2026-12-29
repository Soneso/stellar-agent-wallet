//! Public toolset payments under signed mainnet policies and local RPC fixtures.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "test assertions"
)]

use super::common::tests::mainnet::{
    Fixture, RpcControl, Tool, authorizations, classic_policy, mount_rpc, wire,
};
use super::common::tests::{FrozenInstant, install_wall_clock};
use super::common::{FIRST_INVOKE_UNAVAILABLE_TEXT, assert_business_envelope};
use super::toolsets::StellarToolsetInvokeArgs;
use serde_json::Value;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use stellar_agent_core::approval::{
    AttestationBinding, PendingApprovalStore, process_uid_for_attestation,
};
use stellar_agent_core::timefmt::now_unix_ms;
use stellar_agent_toolsets_runtime::{PinKey, record_first_invoke_grant};

#[path = "toolsets_payment_process_tests.rs"]
mod process;

#[path = "toolsets_payment_replay_tests.rs"]
mod replay;

#[path = "toolsets_proof_row_tests.rs"]
mod proof_rows;

include!("toolsets_canonical_fold_tests.rs");
include!("toolsets_canonical_mismatch_tests.rs");

const TOOLSET: &str = "unattended-payments";
const CONTRACT: &str = "CABAEAQCAIBAEAQCAIBAEAQCAIBAEAQCAIBAEAQCAIBAEAQCAIBAFNSZ";
const INSTALL: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

#[tokio::test]
#[serial_test::serial(keyring, clock)]
#[serial_test::serial]
async fn toolset_budget_escalates_after_retained_spend_without_sockets() {
    use super::common::DispatchOutcome;
    use stellar_agent_core::policy::v1::criteria::state_store::{
        StateKey, WindowEntry, WindowLimit,
    };
    let f = Fixture::new(|raw| outer_budget(&policy(&raw, "allow", "allow", 60)));
    let args = stellar_agent_core::envelope_decode::decode_authoritative_args(
        f.envelope.envelope_xdr(),
        "stellar_pay_commit",
    )
    .unwrap();
    for spent in [false, true] {
        if spent {
            f.server
                .window_store
                .record_authorized(
                    f.server.security_profile(),
                    &[WindowEntry::new(
                        StateKey::new("operator", 1, "unlisted:native", 86_400),
                        now_unix_ms().unwrap(),
                        100,
                        WindowLimit::Unlisted {
                            asset: "native".to_owned(),
                            window: "1d".to_owned(),
                            max_stroops: 100,
                        },
                    )],
                )
                .unwrap();
        }
        let routed = f
            .server
            .dispatch_gate("stellar_pay_commit", &args, "stellar:mainnet")
            .await
            .unwrap();
        let outcome = f
            .server
            .toolset_governing_outcome(
                routed,
                None,
                TOOLSET,
                "stellar_pay_commit",
                &args,
                "stellar:mainnet",
                None,
                None,
            )
            .await
            .unwrap();
        assert_eq!(
            matches!(outcome, DispatchOutcome::RequireApproval(_)),
            spent
        );
        assert_eq!(outcome.governing_ttl_ms(), 600_000);
        if let DispatchOutcome::RequireApproval(approval) = outcome {
            assert_eq!(approval.request.ttl_seconds, 86_400);
        }
    }
}

thread_local! {
    static FAIL_COMMIT_CLOCK: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

struct CommitClockFailureReset(bool);

impl CommitClockFailureReset {
    fn new() -> Self {
        Self(FAIL_COMMIT_CLOCK.replace(false))
    }
}

impl Drop for CommitClockFailureReset {
    fn drop(&mut self) {
        FAIL_COMMIT_CLOCK.set(self.0);
    }
}

#[test]
fn commit_clock_failure_flag_is_restored_on_unwind() {
    let _reset = CommitClockFailureReset::new();
    for previous in [false, true] {
        FAIL_COMMIT_CLOCK.set(previous);
        let result = std::panic::catch_unwind(|| {
            let _reset = CommitClockFailureReset::new();
            FAIL_COMMIT_CLOCK.set(true);
            panic!("clock failure assertion");
        });
        assert!(result.is_err_and(|panic| panic.is::<&str>()));
        assert_eq!(FAIL_COMMIT_CLOCK.get(), previous);
    }
}

#[tokio::test]
#[serial_test::serial(keyring, clock)]
#[serial_test::serial]
async fn public_refreshed_policy_and_chain_mismatch_sign_nothing() {
    for first in [false, true] {
        for changed in ["policy", "chain"] {
            let mut run = Run::with_recording(
                "allow",
                "allow",
                &["propose-transaction", "sign-payment"],
                |raw| raw,
                true,
            )
            .await;
            run.grant(DESTINATIONS[0].0);
            let args = Tool::Pay.prepare_args(&run.f);
            let prepared = run.prepare_route(&args, first).await;
            assert_eq!(prepared["ok"], true, "{prepared}");
            if changed == "policy" {
                Fixture::write_policy(&run.f.raw.replace("sequence = 7", "sequence = 8"));
                run.restart();
            }
            let result = run
                .f
                .server
                .call_stellar_toolset_invoke(StellarToolsetInvokeArgs {
                    toolset: TOOLSET.to_owned(),
                    action: "stellar_pay_commit".to_owned(),
                    chain_id: Some(
                        if changed == "chain" {
                            "stellar:testnet"
                        } else {
                            "stellar:mainnet"
                        }
                        .to_owned(),
                    ),
                    // A missing invocation proof would refuse at the resolver.
                    args: if changed == "chain" {
                        args
                    } else {
                        run.commit_args(args, &prepared)
                    },
                })
                .await;
            if changed == "policy" {
                super::canonical_commit_tests::assert_resigned(&wire(&result.unwrap()));
            } else {
                assert!(
                    matches!(&result, Err(error) if error.message.starts_with("chain_id mismatch:")),
                    "toolset chain must precede invocation proof: {result:?}"
                );
            }
            assert_eq!(run.f.seed_reads.load(Ordering::SeqCst), 0);
            assert!(run.f.server.replay_window.lock().await.is_empty());
            assert!(run.control.sent().is_empty());
            assert!(authorizations(&run.f).is_empty());
        }
    }
}

#[tokio::test]
#[serial_test::serial(keyring, clock)]
#[serial_test::serial]
async fn public_refreshed_commit_clock_failure_is_a_business_refusal() {
    for first in [false, true] {
        let reset = CommitClockFailureReset::new();
        let run = Run::with_recording(
            "allow",
            "allow",
            &["propose-transaction", "sign-payment"],
            |raw| raw,
            true,
        )
        .await;
        run.grant(DESTINATIONS[0].0);
        let args = Tool::Pay.prepare_args(&run.f);
        let prepared = run.prepare_route(&args, first).await;
        assert_eq!(prepared["ok"], true, "{prepared}");
        run.source_sequence(8);
        let now = now_unix_ms().unwrap();
        let _network = stellar_agent_network::clock::set_now_ms_for_test(now);
        let _clock = install_wall_clock(Arc::new(stellar_agent_core::timefmt::MockClock::new(
            move || {
                if FAIL_COMMIT_CLOCK.get() {
                    Err(
                        stellar_agent_core::wallet::WalletLifecycleError::ClockError {
                            detail: "commit clock failed".to_owned(),
                            source: None,
                        },
                    )
                } else {
                    Ok(now)
                }
            },
        )));
        *super::canonical_commit::candidate_hook::NEXT
            .lock()
            .unwrap() = Some(|_| FAIL_COMMIT_CLOCK.set(true));
        let result = run
            .f
            .server
            .call_stellar_toolset_invoke(StellarToolsetInvokeArgs {
                toolset: TOOLSET.to_owned(),
                action: "stellar_pay_commit".to_owned(),
                chain_id: Some("stellar:mainnet".to_owned()),
                args: run.commit_args(args, &prepared),
            })
            .await;
        drop(reset);
        let result =
            wire(&result.expect("clock failure is a business result, not a protocol error"));
        assert_eq!(result["error"]["code"], "wallet.clock_error", "{result}");
        assert_eq!(run.f.seed_reads.load(Ordering::SeqCst), 0);
        assert!(run.f.server.replay_window.lock().await.is_empty());
        assert!(run.control.sent().is_empty());
        assert!(authorizations(&run.f).is_empty());
    }
}

#[tokio::test]
#[serial_test::serial(keyring, clock)]
#[serial_test::serial]
async fn public_refreshed_commit_at_send_by_sends_nothing() {
    static SEND_BY: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    for first in [false, true] {
        let run = Run::with_recording(
            "allow",
            "require_approval",
            &["propose-transaction", "sign-payment"],
            |raw| raw,
            true,
        )
        .await;
        run.grant(DESTINATIONS[0].0);
        let args = Tool::Pay.prepare_args(&run.f);
        let prepared = run.prepare_route(&args, first).await;
        assert_eq!(prepared["ok"], true, "{prepared}");
        let entry = run.pending().pop().unwrap();
        let mut commit = run.commit_args(args, &prepared);
        commit["approval_nonce"] = entry.approval_nonce.clone().into();
        run.f.attest(&entry);
        run.source_sequence(8);
        let now = now_unix_ms().unwrap();
        let _policy_clock = install_wall_clock(Arc::new(
            stellar_agent_core::timefmt::MockClock::new(move || Ok(now)),
        ));
        let clock = Arc::new(stellar_agent_network::clock::set_now_ms_for_test(now));
        *super::canonical_commit::candidate_hook::NEXT
            .lock()
            .unwrap() = Some(|envelope| {
            SEND_BY.store(
                envelope_deadline(envelope) * 1000 - 30_000,
                Ordering::SeqCst,
            );
        });
        let signing_clock = Arc::clone(&clock);
        super::common::tests::mainnet::observe(&run.f.on_seed_read, move || {
            signing_clock.set(SEND_BY.load(Ordering::SeqCst));
        });
        let (warnings, _capture) =
            stellar_agent_test_support::WarningCapture::capture(Some("stellar_agent_network"));
        let result = run.commit_route(commit, true).await;
        *run.f.on_seed_read.lock().unwrap() = None;
        assert_eq!(
            result["error"]["code"], "network.protected_authorization_refused",
            "{result}"
        );
        assert!(
            warnings.seen().iter().any(|row| row
                .get("precondition")
                .is_some_and(|value| value.trim_matches('"') == "deadline_within_margin")),
            "{:?}",
            warnings.seen()
        );
        assert_eq!(run.f.seed_reads.load(Ordering::SeqCst), 1);
        assert!(run.control.sent().is_empty());
    }
}

#[tokio::test]
#[serial_test::serial(keyring, clock)]
#[serial_test::serial]
async fn canonical_toolset_queue_preserves_interval_and_operation_without_sockets() {
    let mut f = Fixture::new(|raw| classic_policy(&raw));
    let reads = f.nonce_reads.load(Ordering::SeqCst);
    super::pay::tests::canonical_queue_checks(
        &mut f.server,
        f.envelope.source(),
        f.envelope.destination(),
    )
    .await;
    assert_eq!(f.nonce_reads.load(Ordering::SeqCst), reads);
    assert_eq!(f.seed_reads.load(Ordering::SeqCst), 0);
    assert!(authorizations(&f).is_empty());
}

#[tokio::test]
#[serial_test::serial(keyring, clock)]
#[serial_test::serial]
async fn public_proofless_toolset_queue_after_restart_refuses() {
    for first in [false, true] {
        let mut run = Run::new(
            "require_approval",
            "allow",
            &["propose-transaction", "sign-payment"],
        )
        .await;
        run.grant(DESTINATIONS[0].0);
        let args = Tool::Pay.prepare_args(&run.f);
        let prepared = run.prepare_route(&args, first).await;
        assert_eq!(prepared["ok"], true, "{prepared}");
        let pending = run.pending().len();
        let commit = run.commit_args(args, &prepared);
        run.restart();
        let reads = run.f.nonce_reads.load(Ordering::SeqCst);
        let result = run.commit_route(commit, true).await;
        assert_eq!(result["error"]["code"], "nonce.expired", "{result}");
        assert_eq!(run.pending().len(), pending);
        assert_eq!(run.f.nonce_reads.load(Ordering::SeqCst), reads);
        assert_eq!(run.f.seed_reads.load(Ordering::SeqCst), 0);
        assert!(run.control.sent().is_empty());
        assert!(authorizations(&run.f).is_empty());
    }
}

#[tokio::test]
#[serial_test::serial(keyring, clock)]
#[serial_test::serial]
async fn public_identical_envelopes_cannot_queue_another_operation() {
    for first in [false, true] {
        let run = Run::new(
            "require_approval",
            "allow",
            &["propose-transaction", "sign-payment"],
        )
        .await;
        run.grant(DESTINATIONS[0].0);
        let now = now_unix_ms().unwrap();
        let _clock = stellar_agent_network::clock::set_now_ms_for_test(now);
        let _policy =
            stellar_agent_core::policy::v1::criteria::state_store::set_query_time_for_test(now);
        let args = Tool::Pay.prepare_args(&run.f);
        let one = run.prepare_route(&args, first).await;
        let mut other = args.clone();
        other["business_id"] = super::common::tests::fresh_business_id().into();
        let two = run.prepare_route(&other, first).await;
        assert_eq!(one["ok"], true, "{one}");
        assert_eq!(two["ok"], true, "{two}");
        assert_eq!(one["data"]["envelope_xdr"], two["data"]["envelope_xdr"]);
        let count = run.pending().len();
        let reads = run.f.nonce_reads.load(Ordering::SeqCst);
        let mut commit = run.commit_args(args, &one);
        commit["nonce"] = two["data"]["nonce"].clone();
        commit["expires_at_unix_ms"] = two["data"]["expires_at_unix_ms"].clone();
        let result = run.commit_route(commit, true).await;
        assert_eq!(
            result["error"]["code"], "operation.business_id_conflict",
            "{result}"
        );
        assert_eq!(run.pending().len(), count);
        assert_eq!(run.f.nonce_reads.load(Ordering::SeqCst), reads);
        assert!(run.f.server.replay_window.lock().await.is_empty());
        assert_eq!(run.f.seed_reads.load(Ordering::SeqCst), 0);
        assert!(run.control.sent().is_empty());
        assert!(authorizations(&run.f).is_empty());
    }
}

#[tokio::test]
#[serial_test::serial(keyring)]
#[serial_test::serial(clock)]
#[serial_test::serial]
async fn public_refreshed_unknown_payment_keeps_one_hold() {
    use stellar_agent_network::policy_state::{BusinessId, OperationStatus};
    for first in [false, true] {
        let run =
            Run::new_enforced("allow", "allow", &["propose-transaction", "sign-payment"]).await;
        run.grant(DESTINATIONS[0].0);
        let args = Tool::Pay.prepare_args(&run.f);
        let id = BusinessId::parse(args["business_id"].as_str().unwrap()).unwrap();
        let prepared = run.prepare_route(&args, first).await;
        assert_eq!(prepared["ok"], true, "{prepared}");
        run.source_sequence(8);
        run.control
            .transaction_unknown
            .store(true, Ordering::SeqCst);
        let commit = run.commit_args(args, &prepared);
        let result = run.commit_route(commit.clone(), true).await;
        assert_eq!(result["error"]["code"], "submission.tx_timeout", "{result}");
        let status =
            OperationStatus::new(&run.f.server.window_store, run.f.server.security_profile());
        let before = status.view(&id).unwrap().unwrap();
        assert_eq!(before.state.wire_name(), "sent_outcome_unknown");
        assert_eq!(before.attempts, 1);
        let pending_native = || -> Vec<Value> {
            super::common::tests::mainnet::ledger(&run.f).unwrap()["entries"]
                .as_array()
                .unwrap()
                .iter()
                .find(|entry| entry["bucket"] == "native")
                .unwrap()["records"]
                .as_array()
                .unwrap()
                .iter()
                .filter(|record| record["status"] == "pending")
                .cloned()
                .collect()
        };
        let pending = pending_native();
        assert_eq!(
            pending.len(),
            1,
            "the unknown payment retains one pending reservation: {pending:?}"
        );
        assert_eq!(
            pending[0]["amount"], "10",
            "the pending record holds the reserved amount: {pending:?}"
        );
        assert_eq!(recorded_amount(&run, "native"), (10, 1));
        let replay = run.commit_route(commit, true).await;
        assert_eq!(replay["data"]["status"], "replayed", "{replay}");
        assert_eq!(status.view(&id).unwrap().unwrap(), before);
        assert_eq!(pending_native(), pending);
        assert_eq!(run.f.seed_reads.load(Ordering::SeqCst), 1);
        assert_eq!(run.control.sent().len(), 1);
        assert_eq!(recorded_amount(&run, "native"), (10, 1));
    }
}

#[tokio::test]
#[serial_test::serial(keyring)]
#[serial_test::serial(clock)]
#[serial_test::serial]
async fn restricted_nonce_clock_failure_is_business_wallet_clock_error() {
    let run = Run::with_recording(
        "allow",
        "allow",
        &["propose-transaction", "sign-payment"],
        |raw| raw,
        true,
    )
    .await;
    run.grant(DESTINATIONS[0].0);
    let args = Tool::Pay.prepare_args(&run.f);
    let prepared = run.prepare_route(&args, false).await;
    assert_eq!(prepared["ok"], true, "{prepared}");
    let fail = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let observed = fail.clone();
    super::common::tests::mainnet::observe(&run.f.on_nonce_read, move || {
        observed.store(true, Ordering::SeqCst);
    });
    let now = now_unix_ms().unwrap();
    let failure = fail.clone();
    let _clock = install_wall_clock(Arc::new(stellar_agent_core::timefmt::MockClock::new(
        move || {
            if failure.load(Ordering::SeqCst) {
                Err(
                    stellar_agent_core::wallet::WalletLifecycleError::ClockError {
                        detail: "clock failed after nonce HMAC began".to_owned(),
                        source: None,
                    },
                )
            } else {
                Ok(now)
            }
        },
    )));
    let result = run
        .f
        .server
        .call_stellar_toolset_invoke(StellarToolsetInvokeArgs {
            toolset: TOOLSET.to_owned(),
            action: "stellar_pay_commit".to_owned(),
            chain_id: Some("stellar:mainnet".to_owned()),
            args: run.commit_args(args, &prepared),
        })
        .await;
    *run.f.on_nonce_read.lock().unwrap() = None;
    assert!(
        fail.load(Ordering::SeqCst),
        "the nonce verification boundary was reached"
    );
    let result = wire(&result.expect("restricted clock failure must be a business result"));
    assert_eq!(result["error"]["code"], "wallet.clock_error", "{result}");
    assert!(run.f.server.replay_window.lock().await.is_empty());
    assert_eq!(run.f.seed_reads.load(Ordering::SeqCst), 0);
    assert!(run.control.sent().is_empty());
    assert!(authorizations(&run.f).is_empty());
}

#[tokio::test]
#[serial_test::serial(keyring, clock)]
#[serial_test::serial]
async fn public_refreshed_grant_expiry_during_nonce_wait_consumes_nothing() {
    for first in [false, true] {
        let run = Run::with_recording(
            "allow",
            "allow",
            &["propose-transaction", "sign-payment"],
            |raw| raw,
            true,
        )
        .await;
        let grant = run.grant(DESTINATIONS[0].0);
        let args = Tool::Pay.prepare_args(&run.f);
        let prepared = run.prepare_route(&args, first).await;
        assert_eq!(prepared["ok"], true, "{prepared}");
        run.source_sequence(8);
        let commit = run.commit_args(args, &prepared);
        let waiting = Arc::new(tokio::sync::Notify::new());
        let release = Arc::new(std::sync::Barrier::new(2));
        let armed = Arc::new(std::sync::atomic::AtomicBool::new(true));
        let (seen, released, once) = (waiting.clone(), release.clone(), armed.clone());
        super::common::tests::mainnet::observe(&run.f.on_nonce_read, move || {
            if once.swap(false, Ordering::SeqCst) {
                seen.notify_one();
                released.wait();
            }
        });
        let clock = stellar_agent_network::clock::set_now_ms_for_test(now_unix_ms().unwrap());
        let (result, ()) = tokio::join!(run.commit_route(commit, true), async {
            waiting.notified().await;
            clock.set(grant.expires_at_unix_ms);
            release.wait();
        });
        *run.f.on_nonce_read.lock().unwrap() = None;
        assert_eq!(result["error"]["code"], "toolset.grant_expired", "{result}");
        assert!(run.f.server.replay_window.lock().await.is_empty());
        assert_eq!(run.f.seed_reads.load(Ordering::SeqCst), 0);
        assert!(run.control.sent().is_empty());
        assert!(authorizations(&run.f).is_empty());
    }
}

#[tokio::test]
#[serial_test::serial(keyring)]
#[serial_test::serial(clock)]
#[serial_test::serial]
async fn public_refreshed_candidate_waiting_for_replay_lock_consumes_nothing() {
    for grant_expired in [false, true] {
        let run = Run::with_recording(
            "allow",
            "allow",
            &["propose-transaction", "sign-payment"],
            |raw| raw,
            true,
        )
        .await;
        let grant = run.grant(DESTINATIONS[0].0);
        let args = Tool::Pay.prepare_args(&run.f);
        let prepared = run.prepare_route(&args, false).await;
        assert_eq!(prepared["ok"], true, "{prepared}");
        let now = now_unix_ms().unwrap();
        let clock = stellar_agent_network::clock::set_now_ms_for_test(now);
        let waiting = Arc::new(tokio::sync::Notify::new());
        let release = Arc::new(std::sync::Barrier::new(2));
        let once = Arc::new(std::sync::atomic::AtomicBool::new(true));
        let (seen, released) = (waiting.clone(), release.clone());
        super::common::tests::mainnet::observe(&run.f.on_nonce_read, move || {
            if once.swap(false, Ordering::SeqCst) {
                seen.notify_one();
                released.wait();
            }
        });
        run.oracle_control.clear();
        let replay_waiting = Arc::new(tokio::sync::Notify::new());
        super::common::restricted_nonce_tests::observe_replay_wait(Some(replay_waiting.clone()));
        let (result, ()) = tokio::join!(
            run.commit_route(run.commit_args(args, &prepared), true),
            async {
                waiting.notified().await;
                let lock = run.f.server.replay_window.lock().await;
                release.wait();
                replay_waiting.notified().await;
                clock.set(if grant_expired {
                    grant.expires_at_unix_ms
                } else {
                    (now / 1000 + 120) * 1000 - 30_000
                });
                drop(lock);
            }
        );
        super::common::restricted_nonce_tests::observe_replay_wait(None);
        *run.f.on_nonce_read.lock().unwrap() = None;
        assert_eq!(
            result["error"]["code"],
            if grant_expired {
                "toolset.grant_expired"
            } else {
                "network.protected_authorization_refused"
            },
            "{result}"
        );
        assert!(run.f.server.replay_window.lock().await.is_empty());
        assert_eq!(run.f.seed_reads.load(Ordering::SeqCst), 0);
        assert!(run.control.sent().is_empty());
        assert!(authorizations(&run.f).is_empty());
        assert_eq!(run.oracle_control.count("getLedgerEntries"), 1);
    }
}

#[tokio::test]
#[serial_test::serial(keyring, clock)]
#[serial_test::serial]
async fn public_refreshed_toolset_deadline_respects_authority_and_send_margin() {
    use stellar_xdr::{
        Limits, Preconditions, ReadXdr, TimeBounds, TimePoint, TransactionEnvelope, WriteXdr,
    };
    type Edit = fn(&mut String);
    fn bounds(text: &mut String, min: u64, remaining: u64) {
        let mut env = TransactionEnvelope::from_xdr_base64(&*text, Limits::none()).unwrap();
        let TransactionEnvelope::Tx(tx) = &mut env else {
            panic!("classic")
        };
        tx.tx.cond = Preconditions::Time(TimeBounds {
            min_time: TimePoint(min),
            max_time: TimePoint(if remaining == 0 {
                0
            } else {
                stellar_agent_network::clock::now_ms().unwrap() / 1000 + remaining
            }),
        });
        *text = env.to_xdr_base64(Limits::none()).unwrap();
    }
    let cases: [(&str, Edit); 5] = [
        ("missing", |s| {
            let mut env = TransactionEnvelope::from_xdr_base64(&*s, Limits::none()).unwrap();
            let TransactionEnvelope::Tx(tx) = &mut env else {
                panic!("classic")
            };
            tx.tx.cond = Preconditions::None;
            *s = env.to_xdr_base64(Limits::none()).unwrap();
        }),
        ("zero", |s| bounds(s, 0, 0)),
        ("minimum", |s| bounds(s, 1, 120)),
        ("overlong", |s| bounds(s, 0, 121)),
        ("margin", |s| bounds(s, 0, 30)),
    ];
    for first in [false, true] {
        for (case, edit) in cases {
            let run = Run::with_recording(
                "allow",
                "allow",
                &["propose-transaction", "sign-payment"],
                |raw| raw,
                true,
            )
            .await;
            run.grant(DESTINATIONS[0].0);
            let mut args = Tool::Pay.prepare_args(&run.f);
            args["memo_text"] = "approved".into();
            let prepared = run.prepare_route(&args, first).await;
            assert_eq!(prepared["ok"], true, "{prepared}");
            let now = now_unix_ms().unwrap() / 1000 * 1000;
            let _clock = stellar_agent_network::clock::set_now_ms_for_test(now);
            let _policy =
                stellar_agent_core::policy::v1::criteria::state_store::set_query_time_for_test(now);
            run.source_sequence(8);
            *super::canonical_commit::candidate_hook::NEXT
                .lock()
                .unwrap() = Some(edit);
            let result = run
                .commit_route(run.commit_args(args, &prepared), true)
                .await;
            assert_eq!(
                result["error"]["code"], "network.protected_authorization_refused",
                "{case}: {result}"
            );
            assert_eq!(run.f.seed_reads.load(Ordering::SeqCst), 0);
            assert!(run.control.sent().is_empty());
            assert!(authorizations(&run.f).is_empty());
        }
    }
}

#[tokio::test]
#[serial_test::serial(keyring, clock)]
#[serial_test::serial]
async fn public_refreshed_toolset_commit_keeps_proof_lease_and_single_effect() {
    for first in [false, true] {
        for alteration in [
            "none",
            "nonce",
            "expiry",
            "foreign-envelope",
            "proof-chain",
            "proof-tool",
            "proof-bytes",
        ] {
            let run = Run::with_recording(
                "allow",
                "require_approval",
                &["propose-transaction", "sign-payment"],
                |raw| raw,
                true,
            )
            .await;
            run.grant(DESTINATIONS[0].0);
            let args = Tool::Pay.prepare_args(&run.f);
            let prepared = run.prepare_route(&args, first).await;
            assert_eq!(prepared["ok"], true, "{prepared}");
            let entry = run.pending().pop().unwrap();
            let mut commit = run.commit_args(args, &prepared);
            commit["approval_nonce"] = entry.approval_nonce.clone().into();
            run.f.attest(&entry);
            match alteration {
                "proof-chain" | "proof-tool" | "proof-bytes" => {
                    let original = prepared["data"]["envelope_xdr"].as_str().unwrap();
                    let bytes = if alteration == "proof-bytes" {
                        format!("{original} ")
                    } else {
                        original.to_owned()
                    };
                    let mut profile = run.f.server.security_profile().clone();
                    if alteration == "proof-chain" {
                        profile.chain_id = "stellar:testnet".parse().unwrap();
                    }
                    let mint =
                        stellar_agent_nonce::NonceMint::from_profile(&profile, "operator").unwrap();
                    let nonce = mint
                        .mint(
                            run.f.server.tool_catalogue.as_ref(),
                            bytes.as_bytes(),
                            now_unix_ms().unwrap(),
                            prepared["data"]["expires_at_unix_ms"].as_u64().unwrap(),
                            if alteration == "proof-tool" {
                                "stellar_claim_commit"
                            } else {
                                "stellar_pay_commit"
                            },
                            if alteration == "proof-chain" {
                                "stellar:testnet"
                            } else {
                                "stellar:mainnet"
                            },
                        )
                        .unwrap();
                    commit["nonce"] = nonce.to_base64().into();
                }
                "nonce" => commit["nonce"] = "A".repeat(64).into(),
                "expiry" => {
                    commit["expires_at_unix_ms"] =
                        (prepared["data"]["expires_at_unix_ms"].as_u64().unwrap() + 1).into()
                }
                "foreign-envelope" => {
                    let mut other = Tool::Pay.prepare_args(&run.f);
                    other["memo_id"] = 17.into();
                    let other = run.prepare_route(&other, !first).await;
                    assert_eq!(other["ok"], true, "{other}");
                    commit["envelope_xdr"] = other["data"]["envelope_xdr"].clone();
                }
                _ => {}
            }
            run.source_sequence(8);
            let result = run.commit_route(commit.clone(), true).await;
            if alteration == "none" {
                assert_eq!(result["ok"], true, "{result}");
                let replay = run.commit_route(commit, true).await;
                assert_eq!(replay["data"]["status"], "replayed", "{replay}");
                assert_eq!(run.f.seed_reads.load(Ordering::SeqCst), 1);
                assert_eq!(run.control.sent().len(), 1);
                assert_eq!(authorizations(&run.f).len(), 1);
                assert_eq!(recorded_amount(&run, "native"), (10, 1));
                assert!(!run.f.server.replay_window.lock().await.is_empty());
            } else {
                let code = if alteration == "foreign-envelope" {
                    "operation.business_id_conflict"
                } else {
                    "nonce.expired"
                };
                assert_eq!(result["error"]["code"], code, "{alteration}: {result}");
                assert_eq!(run.f.seed_reads.load(Ordering::SeqCst), 0);
                assert!(run.control.sent().is_empty());
                assert!(authorizations(&run.f).is_empty());
                assert!(run.f.server.replay_window.lock().await.is_empty());
            }
        }
    }
}

/// `raw` with the native allowances of every rule repeated for the issued
/// `asset`, compared from 100 base units on.
fn allow_issued(raw: &str, asset: &str) -> String {
    let mut doc = raw
        .replace(
            "assets = [\"native\"]",
            &format!("assets = [\"native\", \"{asset}\"]"),
        )
        .parse::<toml_edit::DocumentMut>()
        .unwrap();
    doc["mainnet"]["cross_check_thresholds"][asset] = toml_edit::value("100");
    for rule in doc["rules"].as_array_of_tables_mut().unwrap().iter_mut() {
        let criteria = rule["criteria"].as_array_mut().unwrap();
        let issued_caps: Vec<_> = criteria
            .iter()
            .filter(|criterion| {
                criterion
                    .as_inline_table()
                    .and_then(|table| table.get("asset"))
                    .and_then(toml_edit::Value::as_str)
                    == Some("native")
            })
            .cloned()
            .map(|mut criterion| {
                criterion
                    .as_inline_table_mut()
                    .unwrap()
                    .insert("asset", toml_edit::Value::from(asset));
                criterion
            })
            .collect();
        for criterion in issued_caps {
            criteria.push(criterion);
        }
    }
    doc.to_string()
}

#[tokio::test]
#[serial_test::serial(keyring, clock)]
#[serial_test::serial]
async fn public_late_toolset_commit_signs_fresh_bounded_approved_intent() {
    use stellar_xdr::{Limits, ReadXdr, TransactionEnvelope};
    let issuer = stellar_agent_test_support::signed_envelope::account_id_for_seed([7; 32]);
    let issued_asset = format!("USD:{issuer}");
    let run = Run::with_recording(
        "allow",
        "require_approval",
        &["propose-transaction", "sign-payment"],
        |raw| {
            allow_issued(
                &raw.replace("max_calls = 10", "max_calls = 100"),
                &issued_asset,
            )
        },
        true,
    )
    .await;
    run.issued_entries("USD", &issuer);
    run.grant_asset(DESTINATIONS[0].0, "XLM");
    run.grant_asset(DESTINATIONS[0].0, &issued_asset);
    let mut cases = Vec::new();
    for first in [false, true] {
        for issued in [false, true] {
            for (index, (destination, _, _)) in DESTINATIONS.into_iter().enumerate() {
                let mut args = Tool::Pay.prepare_args(&run.f);
                args["asset"] = if issued {
                    issued_asset.clone()
                } else {
                    "native".into()
                }
                .into();
                args["destination"] = destination.into();
                match (issued, index) {
                    (false, 0) => args["memo_text"] = "approved payment".into(),
                    (false, 1) => args["memo_id"] = 42.into(),
                    (false, _) => args["memo_hash_hex"] = "01".repeat(32).into(),
                    (true, 0) => args["memo_return_hex"] = "02".repeat(32).into(),
                    _ => {}
                }
                cases.push((args, first));
            }
        }
    }
    // The first case waits on real clocks. The other eleven move one virtual
    // clock: core, policy, server and nonce time fall through to the installed
    // core clock on this thread, and the mounted RPC responders read the same
    // clock through the fixture slot. This test never sets the fixture's
    // seed-read advance, so no process-global network override replaces the
    // core clock. Network deadlines keep Tokio's real timer.
    let virtual_ms = Arc::new(std::sync::atomic::AtomicU64::new(0));
    let mut virtual_clock = None;
    let mut real_cases = 0;
    let rpc = stellar_agent_network::StellarRpcClient::new(&run._primary.uri()).unwrap();
    for (index, (args, first)) in cases.into_iter().enumerate() {
        if index > 0 && virtual_clock.is_none() {
            // The virtual clock starts at real time, so it never moves backwards.
            virtual_ms.store(now_unix_ms().unwrap(), Ordering::SeqCst);
            let source = Arc::clone(&virtual_ms);
            virtual_clock = Some(install_wall_clock(Arc::new(
                stellar_agent_core::timefmt::MockClock::new(move || {
                    Ok(source.load(Ordering::SeqCst))
                }),
            )));
        }
        let move_to = |at: u64| {
            if virtual_clock.is_some() {
                virtual_ms.store(at, Ordering::SeqCst);
            }
        };
        let prepare_at = virtual_ms.load(Ordering::SeqCst) + 1_000;
        move_to(prepare_at);
        let prepared = run.prepare_route(&args, first).await;
        assert_eq!(prepared["ok"], true, "{prepared}");
        let entry = run
            .pending()
            .into_iter()
            .find(|e| e.approval_nonce == prepared["data"]["approval"]["approval_nonce"])
            .unwrap();
        assert_eq!(entry.expires_at_unix_ms - entry.created_at_unix_ms, 60_000);
        if virtual_clock.is_some() {
            assert_eq!(entry.created_at_unix_ms, prepare_at, "case {index}");
        } else {
            real_cases += 1;
        }
        let consent_at = entry.created_at_unix_ms + 50_000;
        move_to(consent_at);
        if virtual_clock.is_none() {
            tokio::time::sleep(std::time::Duration::from_millis(
                consent_at.saturating_sub(now_unix_ms().unwrap()),
            ))
            .await;
        } else {
            assert_coordinated_clocks(&run, &rpc, consent_at, index).await;
        }
        assert!(now_unix_ms().unwrap() < entry.expires_at_unix_ms);
        let mut commit = run.commit_args(args, &prepared);
        commit["approval_nonce"] = entry.approval_nonce.clone().into();
        run.f.attest(&entry);
        let commit_at = entry.created_at_unix_ms + 61_000;
        move_to(commit_at);
        if virtual_clock.is_none() {
            tokio::time::sleep(std::time::Duration::from_millis(
                commit_at.saturating_sub(now_unix_ms().unwrap()),
            ))
            .await;
        } else {
            assert_coordinated_clocks(&run, &rpc, commit_at, index).await;
        }
        assert!(now_unix_ms().unwrap() < prepared["data"]["expires_at_unix_ms"].as_u64().unwrap());
        let original = prepared["data"]["envelope_xdr"].as_str().unwrap();
        assert!(envelope_deadline(original) * 1000 < now_unix_ms().unwrap());
        let sequence = 8 + 2 * i64::try_from(index).unwrap();
        run.source_sequence(sequence);
        let commit_started = now_unix_ms().unwrap();
        assert!(
            commit_started > entry.expires_at_unix_ms,
            "case {index}: commit precedes approval expiry"
        );
        assert!(
            commit_started > envelope_deadline(original) * 1000,
            "case {index}: commit precedes original envelope expiry"
        );
        let result = run.commit_route(commit, true).await;
        assert_eq!(result["ok"], true, "{result}");
        let sent = run.control.sent();
        assert_eq!(sent.len(), index + 1);
        assert_eq!(run.f.seed_reads.load(Ordering::SeqCst) as usize, index + 1);
        let TransactionEnvelope::Tx(before) =
            TransactionEnvelope::from_xdr_base64(original, Limits::none()).unwrap()
        else {
            panic!("classic")
        };
        let TransactionEnvelope::Tx(after) =
            TransactionEnvelope::from_xdr_base64(&sent[index], Limits::none()).unwrap()
        else {
            panic!("classic")
        };
        assert_eq!(after.tx.seq_num.0, sequence + 1);
        assert_eq!(after.tx.operations, before.tx.operations);
        assert_eq!(after.tx.memo, before.tx.memo);
        assert_eq!(after.tx.fee, before.tx.fee);
        assert!(envelope_deadline(&sent[index]) > envelope_deadline(original));
        assert!(envelope_deadline(&sent[index]) * 1000 > commit_started + 30_000);
        // The next preparation observes this confirmed sequence before its commit advances it.
        run.source_sequence(sequence + 1);
    }
    assert_eq!(real_cases, 1);
    assert_eq!(run.control.sent().len(), 12);
    assert_eq!(run.f.seed_reads.load(Ordering::SeqCst), 12);
}

/// Asserts that every clock the toolset commit reads shows `at_ms`: core,
/// policy, server, nonce and the close time of the mounted primary RPC.
async fn assert_coordinated_clocks(
    run: &Run,
    rpc: &stellar_agent_network::StellarRpcClient,
    at_ms: u64,
    index: usize,
) {
    assert_eq!(now_unix_ms().unwrap(), at_ms, "case {index}: core clock");
    assert_eq!(
        stellar_agent_core::policy::policy_now_ms().unwrap(),
        at_ms,
        "case {index}: policy clock"
    );
    assert_eq!(
        run.f.server.clock.now_unix_ms().unwrap(),
        at_ms,
        "case {index}: server clock"
    );
    assert_eq!(
        stellar_agent_network::clock::now_ms().unwrap(),
        at_ms,
        "case {index}: nonce clock"
    );
    let report = stellar_agent_network::operational::operational_check(
        rpc,
        stellar_agent_network::operational::readiness_deadline(),
    )
    .await
    .unwrap();
    assert_eq!(
        report.close_time_unix,
        at_ms / 1_000,
        "case {index}: RPC close time"
    );
}

async fn retained_envelope_payment(run: &Run, bound: Option<u64>) -> (Value, Value) {
    use stellar_agent_network::operation_entry::IdentityFacts;
    use stellar_agent_network::policy_state::{BusinessId, OperationKind, OperationTool};
    let mut args = Tool::Pay.prepare_args(&run.f);
    let mut preview = run.prepare_route(&args, false).await;
    assert_eq!(preview["ok"], true, "{preview}");
    if let Some(bound) = bound {
        use stellar_xdr::{
            Limits, Preconditions, ReadXdr, TimeBounds, TimePoint, TransactionEnvelope, WriteXdr,
        };
        let mut envelope = TransactionEnvelope::from_xdr_base64(
            preview["data"]["envelope_xdr"].as_str().unwrap(),
            Limits::none(),
        )
        .unwrap();
        let TransactionEnvelope::Tx(tx) = &mut envelope else {
            panic!("classic")
        };
        tx.tx.cond = Preconditions::Time(TimeBounds {
            min_time: TimePoint(0),
            max_time: TimePoint(bound),
        });
        preview["data"]["envelope_xdr"] = envelope.to_xdr_base64(Limits::none()).unwrap().into();
    }
    args["business_id"] = super::common::tests::fresh_business_id().into();
    let operation = run
        .f
        .server
        .classic_prepare_entry(
            BusinessId::parse(args["business_id"].as_str().unwrap()).unwrap(),
            stellar_agent_network::checked::CheckedConsumer::McpPay,
            run.f.envelope.source(),
            stellar_agent_network::fees::ClassicFeeChoice::Explicit(100),
            &stellar_xdr::Memo::None,
            IdentityFacts::Intent(stellar_agent_core::approval::IntentPayload::Pay {
                destination: args["destination"].as_str().unwrap().to_owned(),
                asset: stellar_agent_core::approval::IntentAsset::Native,
                amount_stroops: 10,
            }),
        )
        .unwrap();
    run.f
        .server
        .prepared_envelope(
            Some(&operation),
            OperationTool::StellarPay,
            OperationKind::Pay,
            preview["data"]["envelope_xdr"].as_str().unwrap().to_owned(),
        )
        .unwrap();
    let prepared = run.prepare_route(&args, true).await;
    assert_eq!(prepared["ok"], true, "{prepared}");
    (args, prepared)
}

/// After the witness a commit reads the clock, then opens the audit writer,
/// then finds its record, and parses the nonce last. With several faults the
/// first of these answers, by nonce, by business ID and through a toolset, and
/// nothing is spent.
#[tokio::test]
#[serial_test::serial(keyring)]
#[serial_test::serial(clock)]
#[serial_test::serial]
async fn late_pay_commit_refusals_keep_their_order() {
    const CORRUPTED: &[u8] = b"not a window file";
    for (route, faults, code) in [
        (
            "nonce",
            &["clock", "audit", "record", "nonce"][..],
            "wallet.clock_error",
        ),
        (
            "nonce",
            &["audit", "record", "nonce"],
            "auth.keyring_not_found",
        ),
        (
            "nonce",
            &["record", "nonce"],
            "submission.record_unavailable",
        ),
        ("nonce", &["nonce"], "nonce.expired"),
        ("id", &["clock", "audit"], "wallet.clock_error"),
        ("id", &["audit"], "auth.keyring_not_found"),
        ("toolset", &["clock", "audit"], "wallet.clock_error"),
        ("toolset", &["audit"], "auth.keyring_not_found"),
    ] {
        let label = format!("{route} {faults:?}");
        let toolset = route == "toolset";
        let run = Run::with_recording(
            "allow",
            "allow",
            &["propose-transaction", "sign-payment"],
            |raw| raw,
            true,
        )
        .await;
        run.grant(DESTINATIONS[0].0);
        let commit = if route == "nonce" {
            let (args, prepared) = retained_envelope_payment(&run, None).await;
            let mut commit = run.commit_args(args, &prepared);
            commit["nonce"] = "not a nonce".into();
            commit
        } else {
            let args = Tool::Pay.prepare_args(&run.f);
            let prepared = run.prepare_route(&args, toolset).await;
            assert_eq!(prepared["ok"], true, "{label}: {prepared}");
            if toolset {
                run.commit_args(args, &prepared)
            } else {
                args
            }
        };
        let window = run.f.server.window_store.path().to_owned();
        let audit_key = run
            .f
            .server
            .security_profile()
            .audit_log_hash_chain_key_id
            .clone();
        let witnessed = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let observed = witnessed.clone();
        run.oracle_control.on_request(move |method| {
            if method != "getLedgerEntries" || observed.swap(true, Ordering::SeqCst) {
                return;
            }
            if faults.contains(&"audit") {
                stellar_agent_core::audit_log::AuditWriterRegistry::remove_for_test("operator");
                keyring_core::Entry::new(&audit_key.service, &audit_key.account)
                    .unwrap()
                    .delete_credential()
                    .unwrap();
            }
            if faults.contains(&"record") {
                std::fs::write(&window, CORRUPTED).unwrap();
            }
        });
        let now = now_unix_ms().unwrap();
        let _network = stellar_agent_network::clock::set_now_ms_for_test(now);
        let failure = witnessed.clone();
        let _clock = install_wall_clock(Arc::new(stellar_agent_core::timefmt::MockClock::new(
            move || {
                if faults.contains(&"clock") && failure.load(Ordering::SeqCst) {
                    Err(
                        stellar_agent_core::wallet::WalletLifecycleError::ClockError {
                            detail: "the commit's clock failed after the witness".to_owned(),
                            source: None,
                        },
                    )
                } else {
                    Ok(now)
                }
            },
        )));
        let result = run.commit_route(commit, toolset).await;
        assert!(
            witnessed.load(Ordering::SeqCst),
            "{label}: the witness boundary was reached"
        );
        assert_eq!(result["error"]["code"], code, "{label}: {result}");
        if faults.contains(&"record") {
            let left = std::fs::read(run.f.server.window_store.path()).unwrap();
            assert_eq!(left, CORRUPTED, "{label}: the window stays as injected");
        } else {
            assert!(
                authorizations(&run.f).is_empty(),
                "{label}: the refusal precedes the mint"
            );
        }
        assert!(run.f.server.replay_window.lock().await.is_empty());
        assert_eq!(run.f.seed_reads.load(Ordering::SeqCst), 0);
        assert!(run.control.sent().is_empty());
    }
}

#[tokio::test]
#[serial_test::serial(keyring, clock)]
#[serial_test::serial]
async fn public_live_legacy_toolset_record_keeps_envelope_commit() {
    use stellar_agent_network::policy_state::{BusinessId, OperationStatus, SlotKind};
    use stellar_xdr::{Limits, ReadXdr, TransactionEnvelope};
    for send_rejected in [false, true] {
        let mut run = Run::with_recording(
            "allow",
            "require_approval",
            &["propose-transaction", "sign-payment"],
            |raw| raw,
            true,
        )
        .await;
        run.grant(DESTINATIONS[0].0);
        let (args, prepared) = retained_envelope_payment(&run, None).await;
        let id = BusinessId::parse(args["business_id"].as_str().unwrap()).unwrap();
        let entry = run
            .pending()
            .into_iter()
            .find(|e| e.approval_nonce == prepared["data"]["approval"]["approval_nonce"])
            .unwrap();
        assert_eq!(
            entry.subject_kind,
            stellar_agent_core::approval::subject::SubjectKind::EnvelopeText
        );
        let mut commit = run.commit_args(args, &prepared);
        run.restart();
        if send_rejected {
            run.control.send_rejected.store(true, Ordering::SeqCst);
        }
        commit["approval_nonce"] = entry.approval_nonce.clone().into();
        run.f.attest(&entry);
        let result = run.commit_route(commit, true).await;
        if send_rejected {
            assert_eq!(result["ok"], false, "{result}");
            assert_eq!(
                result["error"]["code"], "submission.tx_timeout",
                "rejected send must keep timeout error: {result}"
            );
            assert!(
                super::common::tests::mainnet::is_consumed(
                    &super::common::tests::mainnet::stored_approval(&run.f, &entry.approval_nonce)
                        .unwrap(),
                ),
                "owed approval must complete after a failed restricted send"
            );
            let receipts = super::common::tests::mainnet::receipts();
            assert_eq!(receipts.len(), 1);
            assert!(
                receipts[0].approval_consumed,
                "receipt must record completed owed approval after a failed restricted send"
            );
        } else {
            assert_eq!(result["ok"], true, "{result}");
        }
        let sent = run.control.sent();
        assert_eq!(sent.len(), 1);
        let TransactionEnvelope::Tx(sent) =
            TransactionEnvelope::from_xdr_base64(&sent[0], Limits::none()).unwrap()
        else {
            panic!("classic")
        };
        let TransactionEnvelope::Tx(original) = TransactionEnvelope::from_xdr_base64(
            prepared["data"]["envelope_xdr"].as_str().unwrap(),
            Limits::none(),
        )
        .unwrap() else {
            panic!("classic")
        };
        assert_eq!(sent.tx, original.tx);
        assert_eq!(run.f.seed_reads.load(Ordering::SeqCst), 1);
        assert_eq!(
            OperationStatus::new(&run.f.server.window_store, run.f.server.security_profile())
                .view(&id)
                .unwrap()
                .unwrap()
                .slot_kind,
            SlotKind::Envelope
        );
    }
}

#[tokio::test]
#[serial_test::serial(keyring)]
#[serial_test::serial(clock)]
#[serial_test::serial]
async fn public_expired_legacy_toolset_record_signs_nothing() {
    use stellar_agent_network::policy_state::{
        BusinessId, OperationState, OperationStatus, OperationView, SlotKind,
    };
    let run = Run::with_recording(
        "allow",
        "allow",
        &["propose-transaction", "sign-payment"],
        |raw| raw,
        true,
    )
    .await;
    run.grant(DESTINATIONS[0].0);
    let deadline = now_unix_ms().unwrap() / 1000 + 45;
    let (args, prepared) = retained_envelope_payment(&run, Some(deadline)).await;
    let id = BusinessId::parse(args["business_id"].as_str().unwrap()).unwrap();
    let status = OperationStatus::new(&run.f.server.window_store, run.f.server.security_profile());
    let before = status.view(&id).unwrap().unwrap();
    let commit = run.commit_args(args, &prepared);
    for at in [deadline * 1000 - 20_000, deadline * 1000 + 1] {
        tokio::time::sleep(std::time::Duration::from_millis(
            at.saturating_sub(now_unix_ms().unwrap()),
        ))
        .await;
        assert!(now_unix_ms().unwrap() < prepared["data"]["expires_at_unix_ms"].as_u64().unwrap());
        let result = run.commit_route(commit.clone(), true).await;
        assert_eq!(
            result["error"]["code"], "simulation.deadline_invalid",
            "{result}"
        );
        assert!(
            result["error"]["message"]
                .as_str()
                .unwrap()
                .contains("simulate again"),
            "{result}"
        );
        assert_eq!(run.f.seed_reads.load(Ordering::SeqCst), 0);
        assert!(run.control.sent().is_empty());
        assert!(authorizations(&run.f).is_empty());
        let view = status.view(&id).unwrap().unwrap();
        assert_eq!(view.slot_kind, SlotKind::Envelope);
        if at < deadline * 1000 {
            assert_eq!(view, before);
        } else {
            assert_eq!(view.state, OperationState::Expired);
            assert!(
                view.closed_at_ms
                    .is_some_and(|closed| closed >= deadline * 1000),
                "{view:?}"
            );
            assert_eq!(
                view,
                OperationView {
                    state: OperationState::Expired,
                    closed_at_ms: view.closed_at_ms,
                    ..before.clone()
                }
            );
        }
        assert!(
            run.pending().is_empty(),
            "refusal creates no intent consent"
        );
    }
}

#[tokio::test]
#[serial_test::serial(keyring, clock)]
#[serial_test::serial]
async fn public_refreshed_toolset_deadline_clips_to_grant_end() {
    use stellar_agent_core::approval::{ToolsetGrantStore, build_attested_grant};
    for first in [false, true] {
        for (fraction, lifetime) in [(0, 45_000), (123, 45_000), (0, 30_000)] {
            let mut run = Run::with_recording(
                "allow",
                "allow",
                &["propose-transaction", "sign-payment"],
                |raw| raw,
                true,
            )
            .await;
            let releases = Arc::new(std::sync::atomic::AtomicUsize::new(0));
            let released = Arc::clone(&releases);
            run.f
                .server
                .set_toolset_lease_release_probe_for_test(Arc::new(move || {
                    released.fetch_add(1, Ordering::SeqCst);
                }));
            let now = now_unix_ms().unwrap() / 1000 * 1000 - 1000 + fraction;
            let _clock = stellar_agent_network::clock::set_now_ms_for_test(now);
            let _policy =
                stellar_agent_core::policy::v1::criteria::state_store::set_query_time_for_test(now);
            let key = super::common::load_attestation_key(run.f.server.security_profile()).unwrap();
            let grant = build_attested_grant(
                stellar_agent_core::approval::fixtures::approval_nonce(),
                TOOLSET.into(),
                INSTALL.into(),
                "1.0.0".into(),
                "0".repeat(64),
                "sign-payment".into(),
                DESTINATIONS[0].0.into(),
                "XLM".into(),
                1,
                i64::MAX,
                process_uid_for_attestation().unwrap(),
                now,
                lifetime,
                &key,
                &AttestationBinding::new("operator", "stellar:mainnet"),
            )
            .unwrap();
            let end = grant.expires_at_unix_ms;
            ToolsetGrantStore::open(run.grants.clone(), now)
                .unwrap()
                .insert(grant)
                .unwrap();
            let args = Tool::Pay.prepare_args(&run.f);
            let prepared = run.prepare_route(&args, first).await;
            assert_eq!(prepared["ok"], true, "{prepared}");
            run.oracle_control.clear();
            let result = run
                .commit_route(run.commit_args(args, &prepared), true)
                .await;
            if lifetime > 30_000 {
                assert_eq!(result["ok"], true, "{result}");
                assert_eq!(
                    run.oracle_control.count("getLedgerEntries"),
                    1,
                    "the clipped candidate has one final witness"
                );
                let sent = run.control.sent();
                assert_eq!(sent.len(), 1);
                assert_eq!(envelope_deadline(&sent[0]), (end - 1) / 1000);
                assert_eq!(run.f.seed_reads.load(Ordering::SeqCst), 1);
                assert_eq!(
                    releases.load(Ordering::SeqCst),
                    1,
                    "one lease from the final witness through submission"
                );
            } else {
                assert_eq!(
                    releases.load(Ordering::SeqCst),
                    0,
                    "an infeasible deadline refuses before the lease is acquired"
                );
                assert_eq!(
                    run.oracle_control.count("getLedgerEntries"),
                    0,
                    "an infeasible deadline refuses before the oracle"
                );
                assert!(run.f.server.replay_window.lock().await.is_empty());
                assert_eq!(
                    result["error"]["code"], "network.protected_authorization_refused",
                    "{result}"
                );
                assert_eq!(run.f.seed_reads.load(Ordering::SeqCst), 0);
                assert!(run.control.sent().is_empty());
                assert!(authorizations(&run.f).is_empty());
            }
        }
    }
}

#[tokio::test]
#[serial_test::serial(keyring, clock)]
#[serial_test::serial]
async fn public_delayed_outer_approval_keeps_canonical_interval_and_nonce_audit() {
    for first in [false, true] {
        let mut run = Run::with_recording(
            "require_approval",
            "allow",
            &["propose-transaction", "sign-payment"],
            |raw| {
                if first {
                    outer_budget(&raw)
                } else {
                    outer_lifetime(&raw, 600)
                }
            },
            true,
        )
        .await;
        run.grant(DESTINATIONS[0].0);
        let args = Tool::Pay.prepare_args(&run.f);
        let prepared = run.prepare_route(&args, first).await;
        assert_eq!(prepared["ok"], true, "{prepared}");
        assert!(
            run.pending().is_empty(),
            "preparation allows without consent"
        );
        let id = stellar_agent_network::policy_state::BusinessId::parse(
            args["business_id"].as_str().unwrap(),
        )
        .unwrap();
        let view = stellar_agent_network::policy_state::OperationStatus::new(
            &run.f.server.window_store,
            run.f.server.security_profile(),
        )
        .view(&id)
        .unwrap()
        .unwrap();
        if first {
            use stellar_agent_core::policy::v1::criteria::state_store::{
                StateKey, WindowEntry, WindowLimit,
            };
            run.f
                .server
                .window_store
                .record_authorized(
                    run.f.server.security_profile(),
                    &[WindowEntry::new(
                        StateKey::new("operator", 1, "unlisted:native", 86_400),
                        now_unix_ms().unwrap(),
                        100,
                        WindowLimit::Unlisted {
                            asset: "native".to_owned(),
                            window: "1d".to_owned(),
                            max_stroops: 100,
                        },
                    )],
                )
                .unwrap();
        }
        tokio::time::sleep(std::time::Duration::from_secs(5)).await;
        let proofless = run.commit_args(args, &prepared);
        let reads = run.f.nonce_reads.load(Ordering::SeqCst);
        for _ in 0..2 {
            let queued = run.commit_route(proofless.clone(), true).await;
            assert_eq!(
                queued["error"]["code"], "policy.approval_required",
                "{queued}"
            );
        }
        assert_eq!(run.f.nonce_reads.load(Ordering::SeqCst), reads);
        let entries = run.pending();
        assert_eq!(entries.len(), 1);
        // The routed Allow caps both outer approval requirements at 600 seconds.
        let lifetime_ms = 600_000;
        assert_eq!(entries[0].created_at_unix_ms, view.created_at_ms.unwrap());
        assert_eq!(
            entries[0].expires_at_unix_ms,
            view.waiting_expires_at_ms.unwrap()
        );
        assert_eq!(
            entries[0].expires_at_unix_ms - entries[0].created_at_unix_ms,
            lifetime_ms
        );
        assert!(authorizations(&run.f).is_empty());
        assert_eq!(run.f.seed_reads.load(Ordering::SeqCst), 0);
        run.restart();
        let mut commit = proofless;
        commit["approval_nonce"] = entries[0].approval_nonce.clone().into();
        run.f.attest(&entries[0]);
        run.source_sequence(8);
        let result = run.commit_route(commit, true).await;
        assert_eq!(result["ok"], true, "{result}");
        assert_eq!(run.control.sent().len(), 1);
        let audit =
            std::fs::read_to_string(&run.f.server.security_profile().audit_log_path).unwrap();
        let pending = audit
            .lines()
            .filter_map(|line| serde_json::from_str::<Value>(line).ok())
            .find(|row| row["kind"] == "value_action_pending")
            .unwrap();
        let nonce =
            stellar_agent_nonce::Nonce::from_base64(prepared["data"]["nonce"].as_str().unwrap())
                .unwrap();
        assert_eq!(pending["nonce_id"], super::common::nonce_id_prefix(&nonce));
    }
}

#[tokio::test]
#[serial_test::serial(keyring)]
#[serial_test::serial(clock)]
#[serial_test::serial]
async fn public_toolset_endpoint_refusal_precedes_canonical_id_conflict() {
    for first in [false, true] {
        let run = Run::with_recording(
            "allow",
            "allow",
            &["propose-transaction", "sign-payment"],
            |raw| raw,
            true,
        )
        .await;
        run.grant(DESTINATIONS[0].0);
        let args = Tool::Pay.prepare_args(&run.f);
        let prepared = run.prepare_route(&args, first).await;
        assert_eq!(prepared["ok"], true, "{prepared}");
        let mut commit = run.commit_args(args, &prepared);
        commit["memo_text"] = "conflicting memo".into();
        struct FailWhen(Arc<std::sync::atomic::AtomicBool>);
        impl wiremock::Match for FailWhen {
            fn matches(&self, _request: &wiremock::Request) -> bool {
                self.0.load(Ordering::SeqCst)
            }
        }
        let fail_network = Arc::new(std::sync::atomic::AtomicBool::new(true));
        wiremock::Mock::given(wiremock::matchers::body_partial_json(
            serde_json::json!({"method": "getNetwork"}),
        ))
        .and(FailWhen(Arc::clone(&fail_network)))
        .respond_with(wiremock::ResponseTemplate::new(503))
        .with_priority(1)
        .mount(&run._primary)
        .await;
        let refused = run.commit_route(commit.clone(), true).await;
        assert_eq!(
            refused["error"]["code"], "network.endpoint_identity_unavailable",
            "{refused}"
        );
        fail_network.store(false, Ordering::SeqCst);
        let refused = run.commit_route(commit, true).await;
        assert_eq!(
            refused["error"]["code"], "operation.business_id_conflict",
            "{refused}"
        );
        assert_eq!(run.f.seed_reads.load(Ordering::SeqCst), 0);
        assert!(run.control.sent().is_empty());
        assert!(authorizations(&run.f).is_empty());
    }
}

#[tokio::test]
#[serial_test::serial(keyring, clock)]
#[serial_test::serial]
async fn public_refreshed_toolset_fee_cap_drop_signs_nothing() {
    for first in [false, true] {
        let mut run = Run::with_recording(
            "allow",
            "allow",
            &["propose-transaction", "sign-payment"],
            |raw| raw,
            true,
        )
        .await;
        run.grant(DESTINATIONS[0].0);
        let mut args = Tool::Pay.prepare_args(&run.f);
        args["fee"] = "501".into();
        let refused = run.prepare_route(&args, first).await;
        assert_eq!(
            refused["error"]["code"], "fees.percentile_exceeds_cap",
            "{refused}"
        );
        assert_eq!(run.f.seed_reads.load(Ordering::SeqCst), 0);
        assert!(run.control.sent().is_empty());
        assert!(authorizations(&run.f).is_empty());
        args["fee"] = "200".into();
        let prepared = run.prepare_route(&args, first).await;
        assert_eq!(prepared["ok"], true, "{prepared}");
        assert_eq!(
            stellar_agent_network::operation_entry::envelope_facts(
                prepared["data"]["envelope_xdr"].as_str().unwrap(),
                None,
            )
            .unwrap()
            .fee_per_op_stroops,
            200
        );
        Arc::make_mut(&mut run.f.server.profile).classic_max_fee_per_op_stroops = Some(100);
        stellar_agent_core::profile::loader::save_to_dir(
            "operator",
            &run.f.server.profile,
            run.f.server.profiles_dir.as_ref().unwrap(),
        )
        .unwrap();
        run.restart();
        assert_eq!(
            run.f
                .server
                .security_profile()
                .classic_max_fee_per_op_stroops,
            Some(100)
        );
        let refused = run
            .commit_route(run.commit_args(args, &prepared), true)
            .await;
        assert_eq!(
            refused["error"]["code"], "fees.percentile_exceeds_cap",
            "{refused}"
        );
        assert_eq!(run.f.seed_reads.load(Ordering::SeqCst), 0);
        assert!(run.control.sent().is_empty());
        assert!(authorizations(&run.f).is_empty());
    }
}

#[tokio::test]
#[serial_test::serial(keyring, clock)]
#[serial_test::serial]
async fn public_toolset_rebuilt_intent_mismatch_signs_nothing() {
    use stellar_xdr::{
        AccountId, AlphaNum4, Asset, AssetCode4, Hash, Limits, Memo, MuxedAccount, OperationBody,
        PublicKey, ReadXdr, Transaction, TransactionEnvelope, Uint256, WriteXdr,
    };
    type Edit = fn(&mut String);
    fn edit(text: &mut String, mutate: fn(&mut Transaction)) {
        let mut env = TransactionEnvelope::from_xdr_base64(&*text, Limits::none()).unwrap();
        let TransactionEnvelope::Tx(tx) = &mut env else {
            panic!("classic")
        };
        mutate(&mut tx.tx);
        *text = env.to_xdr_base64(Limits::none()).unwrap();
    }
    fn payment(tx: &mut Transaction, mutate: fn(&mut stellar_xdr::PaymentOp)) {
        let mut ops = tx.operations.to_vec();
        let OperationBody::Payment(pay) = &mut ops[0].body else {
            panic!("payment")
        };
        mutate(pay);
        tx.operations = ops.try_into().unwrap();
    }
    let edits: [(&str, Edit); 13] = [
        ("amount", |s| edit(s, |t| payment(t, |p| p.amount += 1))),
        ("destination", |s| {
            edit(s, |t| {
                payment(t, |p| {
                    p.destination = MuxedAccount::Ed25519(Uint256([9; 32]))
                })
            })
        }),
        ("mux-id", |s| {
            edit(s, |t| {
                payment(t, |p| {
                    let MuxedAccount::MuxedEd25519(destination) = &mut p.destination else {
                        panic!("muxed destination")
                    };
                    destination.id += 1;
                })
            })
        }),
        ("source", |s| {
            edit(s, |t| {
                t.source_account = MuxedAccount::Ed25519(Uint256([9; 32]))
            })
        }),
        ("issuer", |s| {
            edit(s, |t| {
                payment(t, |p| {
                    p.asset = Asset::CreditAlphanum4(AlphaNum4 {
                        asset_code: AssetCode4(*b"USD\0"),
                        issuer: AccountId(PublicKey::PublicKeyTypeEd25519(Uint256([8; 32]))),
                    })
                })
            })
        }),
        ("code", |s| {
            edit(s, |t| {
                payment(t, |p| {
                    p.asset = Asset::CreditAlphanum4(AlphaNum4 {
                        asset_code: AssetCode4(*b"EUR\0"),
                        issuer: AccountId(PublicKey::PublicKeyTypeEd25519(Uint256(
                            stellar_strkey::ed25519::PublicKey::from_string(
                                &stellar_agent_test_support::signed_envelope::account_id_for_seed(
                                    [7; 32],
                                ),
                            )
                            .unwrap()
                            .0,
                        ))),
                    })
                })
            })
        }),
        ("asset-kind", |s| {
            edit(s, |t| payment(t, |p| p.asset = Asset::Native))
        }),
        ("memo-none", |s| edit(s, |t| t.memo = Memo::None)),
        ("memo-text", |s| {
            edit(s, |t| {
                t.memo = Memo::Text(b"changed".to_vec().try_into().unwrap())
            })
        }),
        ("memo-id", |s| edit(s, |t| t.memo = Memo::Id(987))),
        ("memo-hash", |s| {
            edit(s, |t| t.memo = Memo::Hash(Hash([1; 32])))
        }),
        ("memo-return", |s| {
            edit(s, |t| t.memo = Memo::Return(Hash([2; 32])))
        }),
        ("fee", |s| edit(s, |t| t.fee = u32::MAX)),
    ];
    for first in [false, true] {
        for (label, edit) in std::iter::once(("unchanged", None))
            .chain(edits.into_iter().map(|(label, edit)| (label, Some(edit))))
        {
            let issuer = stellar_agent_test_support::signed_envelope::account_id_for_seed([7; 32]);
            let asset = format!("USD:{issuer}");
            let run = Run::with_recording(
                "allow",
                "allow",
                &["propose-transaction", "sign-payment"],
                |raw| {
                    let mut doc = raw
                        .replace("\"native\"", &format!("\"{asset}\""))
                        .parse::<toml_edit::DocumentMut>()
                        .unwrap();
                    doc["mainnet"]["cross_check_thresholds"][&asset] = toml_edit::value("100");
                    doc.to_string()
                },
                true,
            )
            .await;
            run.issued_entries("USD", &issuer);
            let destination = DESTINATIONS[usize::from(label == "mux-id")].0;
            run.grant_asset(destination, &asset);
            let mut args = Tool::Pay.prepare_args(&run.f);
            args["destination"] = destination.into();
            args["memo_text"] = "approved".into();
            args["asset"] = asset.into();
            let prepared = run.prepare_route(&args, first).await;
            assert_eq!(prepared["ok"], true, "{prepared}");
            run.source_sequence(8);
            if let Some(edit) = edit {
                *super::canonical_commit::candidate_hook::NEXT
                    .lock()
                    .unwrap() = Some(edit);
            }
            let (warnings, _capture) =
                stellar_agent_test_support::WarningCapture::capture(Some("stellar_agent_network"));
            let result = run
                .commit_route(run.commit_args(args, &prepared), true)
                .await;
            if edit.is_some() {
                let (code, precondition) = match label {
                    "amount" | "destination" | "mux-id" | "issuer" | "code" | "asset-kind" => (
                        "network.protected_authorization_refused",
                        "toolset_restriction_mismatch",
                    ),
                    "source" => ("network.protected_authorization_refused", "source_account"),
                    "fee" => ("network.protected_authorization_refused", "fee_above_cap"),
                    _ => ("simulation.divergence", "intent_divergence"),
                };
                assert_eq!(result["error"]["code"], code, "{label}: {result}");
                assert!(
                    warnings.seen().iter().any(|row| row
                        .get("precondition")
                        .is_some_and(|value| value.trim_matches('"') == precondition)),
                    "{label}: {:?}",
                    warnings.seen()
                );
                assert_eq!(run.f.seed_reads.load(Ordering::SeqCst), 0);
                assert!(run.control.sent().is_empty());
                assert!(authorizations(&run.f).is_empty());
            } else {
                assert_eq!(result["ok"], true, "{result}");
                assert_eq!(run.f.seed_reads.load(Ordering::SeqCst), 1);
                assert_eq!(run.control.sent().len(), 1);
            }
        }
    }
}

#[tokio::test]
#[serial_test::serial(keyring, clock)]
#[serial_test::serial]
async fn public_toolset_preparation_retains_approved_intent_across_routes() {
    use stellar_agent_network::policy_state::{BusinessId, OperationStatus, SlotKind};
    for toolset_first in [false, true] {
        let mut run = Run::new(
            "allow",
            "require_approval",
            &["propose-transaction", "sign-payment"],
        )
        .await;
        run.grant(DESTINATIONS[0].0);
        let args = Tool::Pay.prepare_args(&run.f);
        let reads = [
            "getNetwork",
            "getHealth",
            "getLedgers",
            "getLedgerEntries",
            "getLedgerEntries",
            "getLedgerEntries",
        ];
        let prepared = run.prepare_route(&args, toolset_first).await;
        assert_eq!(prepared["ok"], true, "{prepared}");
        assert_eq!(run.control.methods(), reads);
        run.control.clear();
        let status =
            OperationStatus::new(&run.f.server.window_store, run.f.server.security_profile());
        let id = BusinessId::parse(args["business_id"].as_str().unwrap()).unwrap();
        let before = status.view(&id).unwrap().unwrap();
        assert_eq!(
            before.slot_kind,
            SlotKind::Canonical,
            "toolset first {toolset_first}"
        );
        let resumed = run.prepare_route(&args, !toolset_first).await;
        assert_eq!(run.control.methods(), reads);
        assert_eq!(
            resumed["data"]["envelope_xdr"],
            prepared["data"]["envelope_xdr"]
        );
        assert_ne!(resumed["data"]["nonce"], prepared["data"]["nonce"]);
        assert_eq!(resumed["ok"], true, "{resumed}");
        assert_eq!(
            status.view(&id).unwrap().unwrap().operation_id,
            before.operation_id
        );
        assert_eq!(
            status.view(&id).unwrap().unwrap().waiting_expires_at_ms,
            before.waiting_expires_at_ms
        );
        let entry = run.pending().pop().unwrap();
        assert_eq!(
            entry.subject_kind,
            stellar_agent_core::approval::subject::SubjectKind::IntentDigest
        );
        for id in [
            Value::Null,
            "".into(),
            "bad id".into(),
            "foreign-operation".into(),
        ] {
            let mut bad = run.commit_args(args.clone(), &prepared);
            bad["business_id"] = id.clone();
            let refused = run.commit_route(bad, true).await;
            let expected = if id.is_null() || id == "" {
                "validation.business_id_required"
            } else if id == "bad id" {
                "validation.business_id_invalid"
            } else {
                "operation.business_id_mismatch"
            };
            assert_eq!(refused["error"]["code"], expected, "{refused}");
            assert!(run.control.sent().is_empty());
        }
        run.restart();
        let mut commit = run.commit_args(args, &prepared);
        commit["approval_nonce"] = entry.approval_nonce.clone().into();
        run.f.attest(&entry);
        run.source_sequence(8);
        let result = run.commit_route(commit.clone(), true).await;
        assert_eq!(result["ok"], true, "{result}");
        let sent = run.control.sent();
        assert_eq!(sent.len(), 1);
        let facts = stellar_agent_network::operation_entry::envelope_facts(&sent[0], None).unwrap();
        let decoded = stellar_agent_core::envelope_decode::decode_authoritative_args(
            &sent[0],
            "stellar_pay_commit",
        )
        .unwrap();
        assert_eq!(decoded["sequence_number"], 9);
        assert_ne!(sent[0], prepared["data"]["envelope_xdr"]);
        assert_eq!(facts.fee_per_op_stroops, 100);
        assert_eq!(run.f.seed_reads.load(Ordering::SeqCst), 1);
        let replay = run.commit_route(commit, true).await;
        assert_eq!(replay["data"]["status"], "replayed", "{replay}");
        assert_eq!(run.control.sent().len(), 1);
    }
}

fn policy(raw: &str, outer: &str, routed: &str, ttl: i64) -> String {
    let mut doc = classic_policy(raw)
        .parse::<toml_edit::DocumentMut>()
        .unwrap();
    let rules = doc["rules"].as_array_of_tables_mut().unwrap();
    let mut invocation = rules.get(0).unwrap().clone();
    invocation["match"]["tool"] = toml_edit::value("stellar_toolset_invoke");
    for (rule, decision, reason) in rules
        .iter_mut()
        .filter(|rule| {
            matches!(
                rule["match"]["tool"].as_str(),
                Some("stellar_pay" | "stellar_pay_commit")
            )
        })
        .map(|rule| (rule, routed, "routed consent"))
        .chain(std::iter::once((&mut invocation, outer, "outer consent")))
    {
        rule["decision"] = toml_edit::value(decision);
        rule.remove("reason");
        rule.remove("ttl_secs");
        if decision == "require_approval" {
            rule["reason"] = toml_edit::value(reason);
            rule["ttl_secs"] = toml_edit::value(ttl);
        }
    }
    rules.push(invocation);
    doc.to_string()
}

struct Run {
    f: Fixture,
    control: Arc<RpcControl>,
    oracle_control: Arc<RpcControl>,
    _primary: wiremock::MockServer,
    _oracle: wiremock::MockServer,
    root: tempfile::TempDir,
    grants: std::path::PathBuf,
    /// Opt-outs that keep the legacy-attested run unenforced for every
    /// kind; a test's later enforcement guard overrides them.
    _unenforced: Vec<stellar_agent_network::policy_state::approvals::ConsentEvidenceDisableGuard>,
}

impl Run {
    async fn new(outer: &str, routed: &str, caps: &[&str]) -> Self {
        Self::with_policy(outer, routed, caps, |raw| raw).await
    }

    async fn new_enforced(outer: &str, routed: &str, caps: &[&str]) -> Self {
        Self::build_with(outer, routed, caps, |raw| raw, false, 1, true).await
    }

    async fn with_policy(
        outer: &str,
        routed: &str,
        caps: &[&str],
        edit: impl FnOnce(String) -> String,
    ) -> Self {
        Self::with_recording(outer, routed, caps, edit, false).await
    }

    async fn with_policy_enforced(
        outer: &str,
        routed: &str,
        caps: &[&str],
        edit: impl FnOnce(String) -> String,
    ) -> Self {
        Self::build_with(outer, routed, caps, edit, false, 1, true).await
    }

    async fn with_recording(
        outer: &str,
        routed: &str,
        caps: &[&str],
        edit: impl FnOnce(String) -> String,
        record_keys: bool,
    ) -> Self {
        Self::with_timeout(outer, routed, caps, edit, record_keys, 1).await
    }

    async fn with_timeout(
        outer: &str,
        routed: &str,
        caps: &[&str],
        edit: impl FnOnce(String) -> String,
        record_keys: bool,
        timeout_seconds: u64,
    ) -> Self {
        Self::build_with(
            outer,
            routed,
            caps,
            edit,
            record_keys,
            timeout_seconds,
            false,
        )
        .await
    }

    async fn build_with(
        outer: &str,
        routed: &str,
        caps: &[&str],
        edit: impl FnOnce(String) -> String,
        record_keys: bool,
        timeout_seconds: u64,
        enforced: bool,
    ) -> Self {
        let primary = wiremock::MockServer::start().await;
        let oracle = wiremock::MockServer::start().await;
        let mut f = super::common::tests::mainnet::route_fixture(
            Fixture::build(
                |raw| edit(policy(&raw, outer, routed, 60)),
                |profile| profile.submit_timeout_seconds = Some(timeout_seconds),
                record_keys,
            ),
            &primary,
            &oracle,
        );
        let control = mount_rpc(&f, &primary).await;
        let oracle_control = mount_rpc(&f, &oracle).await;
        let root = tempfile::tempdir().unwrap();
        let pin = PinKey::from_bytes(zeroize::Zeroizing::new([0x63; 32]));
        stellar_agent_toolsets_install::write_toolset_for_test(
            root.path(),
            TOOLSET,
            caps,
            &[],
            "2020-01-01T00:00:00Z",
            INSTALL,
            &pin,
        )
        .unwrap();
        let grants = root.path().join("grants.toml");
        f.server
            .set_toolsets_root_for_test(root.path().to_path_buf());
        f.server.set_toolset_pin_key_for_test(pin);
        f.server.set_grant_store_path_for_test(grants.clone());
        let unenforced = if enforced {
            Vec::new()
        } else {
            super::common::tests::mainnet::unenforced(&f)
        };
        Self {
            _unenforced: unenforced,
            f,
            control,
            oracle_control,
            _primary: primary,
            _oracle: oracle,
            root,
            grants,
        }
    }

    /// Attests `entry` and records direct-anchored consent and delivery evidence
    /// through the shared canonical fixture helper without any consent-evidence opt-out.
    fn deliver_approval(&self, entry: &stellar_agent_core::approval::PendingApproval) {
        self.f.attest_unrecorded(entry);
        super::common::tests::mainnet::ClassicRun::deliver_canonical_consent(
            &self.f,
            &entry.approval_nonce,
            "stellar_pay_commit",
            false,
            false,
        );
    }

    fn grant(&self, destination: &str) -> stellar_agent_core::approval::ToolsetGrant {
        self.grant_asset(destination, "XLM")
    }

    fn grant_asset(
        &self,
        destination: &str,
        asset: &str,
    ) -> stellar_agent_core::approval::ToolsetGrant {
        let key = super::common::load_attestation_key(self.f.server.security_profile()).unwrap();
        record_first_invoke_grant(
            "operator",
            &stellar_agent_core::approval::fixtures::approval_nonce(),
            TOOLSET,
            INSTALL,
            "1.0.0",
            &"0".repeat(64),
            "sign-payment",
            destination,
            asset,
            1,
            i64::MAX,
            &process_uid_for_attestation().unwrap(),
            now_unix_ms().unwrap(),
            &key,
            &AttestationBinding::new("operator", "stellar:mainnet"),
            Some(self.grants.clone()),
        )
        .unwrap()
    }

    fn issued_entries(&self, code: &str, issuer: &str) {
        use stellar_agent_test_support::xdr_fixtures::{
            trustline_entry_xdr, trustline_ledger_key_xdr,
        };
        self.edit_source(|account| account.num_sub_entries += 1);
        let mut entries = self.control.entries.lock().unwrap().clone().unwrap();
        entries.push(serde_json::json!({
            "key": trustline_ledger_key_xdr(self.f.envelope.source(), code, issuer),
            "xdr": trustline_entry_xdr(self.f.envelope.source(), code, issuer, 1_000_000),
            "lastModifiedLedgerSeq": 100
        }));
        *self.control.entries.lock().unwrap() = Some(entries.clone());
        *self.oracle_control.entries.lock().unwrap() = Some(entries);
    }

    fn source_sequence(&self, sequence: i64) {
        self.edit_source(|account| account.seq_num = stellar_xdr::SequenceNumber(sequence));
    }

    /// Applies `edit` to the source account that both endpoints report.
    fn edit_source(&self, edit: impl Fn(&mut stellar_xdr::AccountEntry)) {
        let entries = self.edited_entries(edit);
        *self.control.entries.lock().unwrap() = Some(entries.clone());
        *self.oracle_control.entries.lock().unwrap() = Some(entries);
    }

    /// The primary's entries with `edit` applied to the source account.
    fn edited_entries(
        &self,
        edit: impl Fn(&mut stellar_xdr::AccountEntry),
    ) -> Vec<serde_json::Value> {
        use stellar_agent_test_support::xdr_fixtures::account_ledger_key_xdr;
        use stellar_xdr::{LedgerEntryData, Limits, ReadXdr, WriteXdr};
        let key = account_ledger_key_xdr(self.f.envelope.source());
        let mut entries = self
            .control
            .entries
            .lock()
            .unwrap()
            .clone()
            .unwrap_or_else(|| super::common::tests::mainnet::fixture_entries(&self.f));
        for entry in &mut entries {
            if entry["key"] == key {
                let mut data = LedgerEntryData::from_xdr_base64(
                    entry["xdr"].as_str().unwrap(),
                    Limits::none(),
                )
                .unwrap();
                let LedgerEntryData::Account(account) = &mut data else {
                    panic!("the source key must hold an account");
                };
                edit(account);
                entry["xdr"] = data.to_xdr_base64(Limits::none()).unwrap().into();
            }
        }
        entries
    }

    async fn invoke_raw(&self, action: &str, args: Value) -> rmcp::model::CallToolResult {
        self.f
            .server
            .call_stellar_toolset_invoke(StellarToolsetInvokeArgs {
                toolset: TOOLSET.to_owned(),
                action: action.to_owned(),
                chain_id: Some("stellar:mainnet".to_owned()),
                args,
            })
            .await
            .unwrap()
    }

    async fn invoke(&self, action: &str, args: Value) -> Value {
        wire(&self.invoke_raw(action, args).await)
    }

    fn pending(&self) -> Vec<stellar_agent_core::approval::PendingApproval> {
        let path = self
            .f
            .server
            .resolve_approval_dir()
            .unwrap()
            .join("operator.toml");
        if !path.exists() {
            return Vec::new();
        }
        let store = PendingApprovalStore::open(path).unwrap();
        store
            .snapshot(now_unix_ms().unwrap())
            .iter()
            .map(|entry| store.get(&entry.approval_nonce).unwrap().clone())
            .collect()
    }

    fn commit_args(&self, mut args: Value, prepared: &Value) -> Value {
        for field in ["envelope_xdr", "nonce", "expires_at_unix_ms"] {
            args[field] = prepared["data"][field].clone();
        }
        args
    }

    fn restart(&mut self) {
        let profile = (*self.f.server.profile).clone();
        let primary = url::Url::parse(&profile.rpc_url).unwrap();
        let oracle = profile.oracle_provider_url.as_ref().unwrap();
        self.f.server = crate::server::WalletServer::new_with_selection_and_routes_for_test(
            profile.clone(),
            stellar_agent_core::profile::name::ProfileNameSource::Flag,
            self.f.server.profiles_dir.as_ref().unwrap(),
            &[
                (primary.host_str().unwrap(), self._primary.uri().as_str()),
                (oracle.host_str().unwrap(), self._oracle.uri().as_str()),
            ],
        )
        .unwrap();
        self.f
            .server
            .set_toolsets_root_for_test(self.root.path().to_owned());
        self.f
            .server
            .set_grant_store_path_for_test(self.grants.clone());
        self.f
            .server
            .set_toolset_pin_key_for_test(PinKey::from_bytes(zeroize::Zeroizing::new([0x63; 32])));
    }

    async fn prepare_route(&self, args: &Value, toolset: bool) -> Value {
        if toolset {
            self.invoke("stellar_pay", args.clone()).await
        } else {
            wire(&Tool::Pay.prepare(&self.f.server, args).await)
        }
    }

    async fn commit_route(&self, args: Value, toolset: bool) -> Value {
        if toolset {
            self.invoke("stellar_pay_commit", args).await
        } else {
            wire(&Tool::Pay.commit(&self.f.server, args).await.unwrap())
        }
    }
}

#[tokio::test]
#[serial_test::serial(keyring)]
#[serial_test::serial(clock)]
#[serial_test::serial]
async fn toolset_preparation_composes_before_exposure() {
    for outer in ["allow", "require_approval", "deny"] {
        let run = Run::new(outer, "allow", &["propose-transaction"]).await;
        let args = Tool::Pay.prepare_args(&run.f);
        let result = run
            .f
            .server
            .call_stellar_toolset_invoke(StellarToolsetInvokeArgs {
                toolset: TOOLSET.to_owned(),
                action: "stellar_pay".to_owned(),
                chain_id: Some("stellar:mainnet".to_owned()),
                args,
            })
            .await;
        assert!(
            result.is_ok(),
            "a propose-only installation reaches shared preparation without a grant: {result:?}"
        );
        let result = wire(&result.unwrap());
        match outer {
            "allow" => {
                assert_eq!(result["ok"], true, "{result}");
                assert!(result["data"]["nonce"].is_string());
                assert!(result["data"]["approval"].is_null());
                assert!(run.pending().is_empty());
            }
            "require_approval" => {
                assert_eq!(result["ok"], true, "{result}");
                let entries = run.pending();
                assert_eq!(entries.len(), 1);
                assert_eq!(
                    result["data"]["approval"]["approval_nonce"],
                    entries[0].approval_nonce
                );
                assert_eq!(entries[0].reason.as_deref(), Some("outer consent"));
                assert_eq!(
                    entries[0].expires_at_unix_ms - entries[0].created_at_unix_ms,
                    60_000
                );
            }
            _ => {
                assert_eq!(
                    result["error"]["code"], "policy.deny.explicit_rule_deny",
                    "{result}"
                );
                assert!(result.get("data").is_none());
                assert!(run.pending().is_empty());
            }
        }
        assert!(!run.grants.exists(), "a proposal needs no signing grant");
        assert!(run.control.sent().is_empty());
        assert!(authorizations(&run.f).is_empty());
        assert_eq!(run.f.seed_reads.load(Ordering::SeqCst), 0);
    }
}

/// Fails only the `failing`th wall-clock read on this thread from now on;
/// the counter holds the reads made so far. The network clock reads the
/// same wall clock while no network override is set.
fn fail_read(
    failing: usize,
    at_failure: impl Fn() + Send + Sync + 'static,
) -> (
    stellar_agent_core::timefmt::test_clock::Guard,
    Arc<std::sync::atomic::AtomicUsize>,
) {
    let reads = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let counted = Arc::clone(&reads);
    let guard = stellar_agent_core::timefmt::test_clock::install(Arc::new(
        stellar_agent_core::timefmt::MockClock::new(move || {
            let read = counted.fetch_add(1, Ordering::SeqCst) + 1;
            if read == failing {
                at_failure();
                return Err(
                    stellar_agent_core::wallet::WalletLifecycleError::ClockError {
                        detail: "scripted clock failure".to_owned(),
                        source: None,
                    },
                );
            }
            Ok(u64::try_from(
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap()
                    .as_millis(),
            )
            .unwrap())
        }),
    ));
    (guard, reads)
}

/// Each of four mainnet routes runs on a fresh fixture for every failing
/// wall-clock read, until the invocation makes fewer reads than the fault.
/// Every reached read must avoid a protocol error, and each route must
/// include a failure that stops the call.
#[tokio::test(flavor = "current_thread")]
#[serial_test::serial(keyring)]
#[serial_test::serial(clock)]
#[serial_test::serial]
async fn mainnet_payment_clock_failures_are_business_results() {
    let mut failures = Vec::new();
    for (label, routed, stage) in [
        ("direct preparation", "require_approval", 0),
        ("toolset preparation", "require_approval", 1),
        ("toolset commit queue", "require_approval", 2),
        ("granted toolset commit", "allow", 3),
    ] {
        let mut stopped = 0;
        for failing in 1..2_000 {
            let run = Run::new("allow", routed, &["propose-transaction", "sign-payment"]).await;
            run.grant(run.f.envelope.destination());
            let args = Tool::Pay.prepare_args(&run.f);
            let commit = if stage >= 2 {
                let prepared = run.prepare_route(&args, false).await;
                assert_eq!(prepared["ok"], true, "{label}: {prepared}");
                Some(run.commit_args(args.clone(), &prepared))
            } else {
                None
            };
            let (guard, reads) = fail_read(failing, || {});
            let answer = match (stage, commit) {
                (0, _) => Tool::Pay.prepare_result(&run.f.server, &args).await,
                (1, _) => {
                    run.f
                        .server
                        .call_stellar_toolset_invoke(StellarToolsetInvokeArgs {
                            toolset: TOOLSET.to_owned(),
                            action: "stellar_pay".to_owned(),
                            chain_id: Some("stellar:mainnet".to_owned()),
                            args,
                        })
                        .await
                }
                (_, Some(args)) => {
                    run.f
                        .server
                        .call_stellar_toolset_invoke(StellarToolsetInvokeArgs {
                            toolset: TOOLSET.to_owned(),
                            action: "stellar_pay_commit".to_owned(),
                            chain_id: Some("stellar:mainnet".to_owned()),
                            args,
                        })
                        .await
                }
                (_, None) => unreachable!(),
            };
            drop(guard);
            if reads.load(Ordering::SeqCst) < failing {
                break;
            }
            match answer {
                Ok(result) if result.is_error != Some(true) => {}
                Ok(_) => stopped += 1,
                Err(error) => {
                    stopped += 1;
                    failures.push(format!(
                        "{label} at read {failing}: a protocol error: {error:?}"
                    ));
                }
            }
        }
        assert!(stopped > 0, "{label}: a failing read stops the route");
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

/// Each admitted mainnet clock boundary returns the complete wallet clock
/// envelope and leaves the effects captured at the failed read unchanged.
/// C1, C2 and C9 may retain staging; none of them retains an approval.
/// C5 is excluded by mainnet rule-proposal admission; C8 is off-mainnet only.
async fn assert_clock_boundary(label: &str, routed: &str, stage: u8, failing: usize) {
    #[derive(Debug, PartialEq, Eq)]
    struct Effects {
        files: Vec<Option<Vec<u8>>>,
        signer: u32,
        nonce: u32,
    }
    let run = Run::new("allow", routed, &["propose-transaction", "sign-payment"]).await;
    run.grant(run.f.envelope.destination());
    let args = Tool::Pay.prepare_args(&run.f);
    let commit = if stage >= 4 {
        let (args, prepared) = retained_envelope_payment(&run, None).await;
        Some(run.commit_args(args, &prepared))
    } else if stage >= 2 {
        let prepared = run.prepare_route(&args, false).await;
        assert_eq!(prepared["ok"], true, "{label}: {prepared}");
        Some(run.commit_args(args.clone(), &prepared))
    } else {
        None
    };
    let paths = [
        run.f.server.window_store.path().to_path_buf(),
        run.f.server.security_profile().audit_log_path.clone(),
        run.f
            .server
            .resolve_approval_dir()
            .unwrap()
            .join("operator.toml"),
        run.grants.clone(),
    ];
    let seed = Arc::clone(&run.f.seed_reads);
    let nonce = Arc::clone(&run.f.nonce_reads);
    let snapshot = Arc::new(move || Effects {
        files: paths.iter().map(|path| std::fs::read(path).ok()).collect(),
        signer: seed.load(Ordering::SeqCst),
        nonce: nonce.load(Ordering::SeqCst),
    });
    let captured = Arc::new(std::sync::Mutex::new(None));
    let observed = Arc::clone(&captured);
    let capture = Arc::clone(&snapshot);
    let (guard, reads) = fail_read(failing, move || {
        *observed.lock().unwrap() = Some(capture());
    });
    let answer = match (stage, commit) {
        (0, _) => Tool::Pay.prepare_result(&run.f.server, &args).await,
        (1, _) => {
            run.f
                .server
                .call_stellar_toolset_invoke(StellarToolsetInvokeArgs {
                    toolset: TOOLSET.to_owned(),
                    action: "stellar_pay".to_owned(),
                    chain_id: Some("stellar:mainnet".to_owned()),
                    args,
                })
                .await
        }
        (5, Some(mut args)) => {
            args["chain_id"] = "stellar:mainnet".into();
            run.f
                .server
                .call_stellar_pay_commit(serde_json::from_value(args).unwrap())
                .await
        }
        (_, Some(args)) => {
            run.f
                .server
                .call_stellar_toolset_invoke(StellarToolsetInvokeArgs {
                    toolset: TOOLSET.to_owned(),
                    action: "stellar_pay_commit".to_owned(),
                    chain_id: Some("stellar:mainnet".to_owned()),
                    args,
                })
                .await
        }
        (_, None) => unreachable!(),
    };
    drop(guard);
    assert_eq!(
        reads.load(Ordering::SeqCst),
        failing,
        "{label}: reached the boundary and made no later clock read"
    );
    assert!(answer.is_ok(), "{label}: business result, got {answer:?}");
    let answer = answer.unwrap();
    assert_eq!(answer.is_error, Some(true), "{label}");
    assert_eq!(answer.content.len(), 1, "{label}");
    assert_eq!(answer.structured_content, None, "{label}");
    assert_eq!(answer.meta, None, "{label}");
    let body = wire(&answer);
    assert!(
        body["request_id"].as_str().is_some_and(|id| !id.is_empty()),
        "{label}"
    );
    assert_eq!(
        body,
        serde_json::json!({
            "ok": false,
            "request_id": body["request_id"],
            "error": {
                "code": "wallet.clock_error",
                "message": "system clock error: wallet clock error: scripted clock failure"
            }
        }),
        "{label}: exact wallet clock envelope"
    );
    assert_eq!(
        captured.lock().unwrap().as_ref(),
        Some(&snapshot()),
        "{label}: no later ledger, approval, grant, audit, signer or nonce effect"
    );
    assert!(
        run.f.server.replay_window.lock().await.is_empty(),
        "{label}: no consumption"
    );
    assert!(run.control.sent().is_empty(), "{label}: no submission");
    assert_eq!(
        run.f.seed_reads.load(Ordering::SeqCst),
        0,
        "{label}: no signature"
    );
    assert!(
        authorizations(&run.f).is_empty(),
        "{label}: no authorization"
    );
}

// Each case is independently runnable so a mapper probe pins its read ordinal.
macro_rules! clock_case {
    ($name:ident, $label:literal, $routed:literal, $stage:literal, $read:literal) => {
        #[tokio::test(flavor = "current_thread")]
        #[serial_test::serial(keyring)]
        #[serial_test::serial(clock)]
        #[serial_test::serial]
        async fn $name() {
            assert_clock_boundary($label, $routed, $stage, $read).await;
        }
    };
}

clock_case!(
    clock_c7_direct_protected_deadline,
    "C7 direct protected deadline",
    "require_approval",
    0,
    7
);

clock_case!(
    clock_c1_direct_canonical_deadline,
    "C1 direct canonical deadline",
    "require_approval",
    0,
    8
);

clock_case!(
    clock_c9_direct_preparation_insertion,
    "C9 direct preparation insertion",
    "require_approval",
    0,
    13
);

clock_case!(
    clock_c2_direct_nonce_mint,
    "C2 direct nonce mint",
    "require_approval",
    0,
    12
);

clock_case!(
    clock_c7_toolset_protected_deadline,
    "C7 toolset protected deadline",
    "require_approval",
    1,
    7
);

clock_case!(
    clock_c1_toolset_canonical_deadline,
    "C1 toolset canonical deadline",
    "require_approval",
    1,
    8
);

clock_case!(
    clock_c9_toolset_preparation_insertion,
    "C9 toolset preparation insertion",
    "require_approval",
    1,
    13
);

clock_case!(
    clock_c2_toolset_nonce_mint,
    "C2 toolset nonce mint",
    "require_approval",
    1,
    12
);

clock_case!(
    clock_c9_mainnet_queue_insertion,
    "C9 mainnet queue insertion",
    "require_approval",
    2,
    20
);

clock_case!(
    clock_c4_sign_payment_router,
    "C4 sign-payment router",
    "allow",
    3,
    1
);

clock_case!(
    clock_c6_canonical_restriction,
    "C6 canonical restriction",
    "allow",
    3,
    28
);

clock_case!(
    clock_c3_toolset_envelope_commit,
    "C3 toolset envelope commit",
    "allow",
    4,
    16
);

clock_case!(
    clock_c6_envelope_restriction,
    "C6 envelope restriction",
    "allow",
    4,
    25
);

clock_case!(
    clock_envelope_nonce_expiry,
    "envelope commit nonce expiry",
    "allow",
    4,
    24
);

clock_case!(
    clock_envelope_lease_resolution,
    "envelope commit grant lease read",
    "allow",
    4,
    20
);

clock_case!(
    clock_envelope_lease_recheck,
    "envelope commit grant lease recheck",
    "allow",
    4,
    21
);

clock_case!(
    clock_c3_direct_envelope_commit,
    "C3 direct envelope commit",
    "allow",
    5,
    15
);

/// On an admitted mainnet profile both toolset payment actions pay a C
/// recipient: the commit takes the preparation's proof, sends the prepared
/// transaction once under the signed total cap, and records the C address.
/// The classic cap of the same policy lies below the total.
#[tokio::test]
#[serial_test::serial(keyring)]
#[serial_test::serial(clock)]
#[serial_test::serial]
async fn public_contract_payment_commits_after_mainnet_admission() {
    use stellar_agent_network::policy_state::{BusinessId, OperationStatus};
    const RESOURCE_FEE: u32 = 40_000;
    let run = Run::with_policy_enforced(
        "allow",
        "allow",
        &["propose-transaction", "sign-payment"],
        |raw| {
            stellar_agent_core::approval::protected_fixtures::with_contract_payments(
                &raw,
                CONTRACT,
                2 * RESOURCE_FEE,
            )
        },
    )
    .await;
    for control in [&run.control, &run.oracle_control] {
        control
            .sac_resource_fee
            .store(RESOURCE_FEE, Ordering::SeqCst);
    }
    run.grant(CONTRACT);
    let mut args = Tool::Pay.prepare_args(&run.f);
    args["destination"] = CONTRACT.into();
    let prepared = run.prepare_route(&args, true).await;
    assert_eq!(prepared["ok"], true, "{prepared}");
    assert_eq!(
        prepared["data"]["simulation"]["fee_stroops"],
        (RESOURCE_FEE + 100).to_string()
    );
    // The arguments of a G address do not match the prepared envelope.
    let mut account = run.commit_args(args.clone(), &prepared);
    account["destination"] = DESTINATIONS[0].0.into();
    let reads = run.control.methods().len() + run.oracle_control.methods().len();
    let refused = run.commit_route(account, true).await;
    assert_eq!(
        refused["error"]["code"], "validation.contract_payment_invalid",
        "{refused}"
    );
    assert_eq!(
        run.control.methods().len() + run.oracle_control.methods().len(),
        reads,
        "no request"
    );
    let committed = run
        .commit_route(run.commit_args(args.clone(), &prepared), true)
        .await;
    assert_eq!(committed["ok"], true, "{committed}");
    assert_eq!(committed["data"]["destination"], CONTRACT);
    assert_eq!(run.control.count("simulateTransaction"), 1);
    let sent = run.control.sent();
    assert_eq!(sent.len(), 1);
    assert_eq!(run.f.seed_reads.load(Ordering::SeqCst), 1);
    let id = BusinessId::parse(args["business_id"].as_str().unwrap()).unwrap();
    let view = OperationStatus::new(&run.f.server.window_store, run.f.server.security_profile())
        .view(&id)
        .unwrap()
        .unwrap();
    assert_eq!(
        view.destinations,
        stellar_agent_core::profile::receipt::PaymentDestinations::Single(CONTRACT.to_owned())
    );
}

/// A parked toolset payment answers the approval block of `stellar_pay`. For a
/// contract recipient it leaves out the fees that only the simulation knows.
/// The same call with the nonce of that block succeeds after the approval.
#[tokio::test]
#[serial_test::serial(keyring)]
#[serial_test::serial(clock)]
#[serial_test::serial]
async fn a_parked_toolset_payment_answers_the_direct_approval_block() {
    const RESOURCE_FEE: u32 = 40_000;
    for (destination, simulated_fees) in [
        (DESTINATIONS[0].0, &[][..]),
        (
            CONTRACT,
            &[
                "inclusion_bid_stroops",
                "resource_fee_stroops",
                "total_fee_cap_stroops",
            ][..],
        ),
    ] {
        let run = Run::with_policy(
            "allow",
            "require_approval",
            &["propose-transaction", "sign-payment"],
            |raw| {
                stellar_agent_core::approval::protected_fixtures::with_contract_payments(
                    &raw,
                    CONTRACT,
                    2 * RESOURCE_FEE,
                )
            },
        )
        .await;
        for control in [&run.control, &run.oracle_control] {
            control
                .sac_resource_fee
                .store(RESOURCE_FEE, Ordering::SeqCst);
        }
        run.grant(destination);
        let mut args = Tool::Pay.prepare_args(&run.f);
        args["destination"] = destination.into();
        let prepared = run.prepare_route(&args, false).await;
        assert_eq!(prepared["ok"], true, "{prepared}");
        let mut direct = prepared["data"]["approval"].clone();
        let summary = direct["summary"].as_object_mut().unwrap();
        for fee in simulated_fees {
            assert!(summary.remove(*fee).is_some(), "{fee}: {prepared}");
        }
        let mut commit = run.commit_args(args, &prepared);
        let parked = run.commit_route(commit.clone(), true).await;
        assert_eq!(
            parked["error"]["code"], "policy.approval_required",
            "{parked}"
        );
        let block = &parked["error"]["details"]["approval"];
        assert_eq!(*block, direct);
        let nonce = block["approval_nonce"].as_str().unwrap();
        assert!(
            parked["error"]["message"].as_str().unwrap().contains(nonce),
            "{parked}"
        );
        commit["approval_nonce"] = nonce.into();
        let entries = run.pending();
        assert_eq!(entries.len(), 1);
        run.f.attest(&entries[0]);
        let committed = run.commit_route(commit, true).await;
        assert_eq!(committed["ok"], true, "{committed}");
        assert_eq!(run.control.sent().len(), 1);
    }
}

/// The issuer of an asset pays it without a trustline on the direct and the
/// toolset route. The commit compares the observed absence of the line with the
/// second endpoint, and a payer without XLM for the fee is refused. The policy
/// has no total cap, so that payer's payment to a C address refuses for the cap.
#[tokio::test]
#[serial_test::serial(keyring, clock)]
#[serial_test::serial]
async fn public_issuer_payment_needs_no_trustline() {
    use stellar_agent_test_support::xdr_fixtures::trustline_ledger_key_xdr;
    let source = &stellar_agent_test_support::signed_envelope::account_id_for_seed([42; 32]);
    let asset = format!("USD:{source}");
    for toolset in [false, true] {
        let run = Run::with_policy_enforced(
            "allow",
            "allow",
            &["propose-transaction", "sign-payment"],
            |raw| allow_issued(&raw, &asset),
        )
        .await;
        assert_eq!(run.f.envelope.source(), source);
        run.grant_asset(DESTINATIONS[0].0, &asset);
        let mut args = Tool::Pay.prepare_args(&run.f);
        args["asset"] = asset.clone().into();
        let prepared = run.prepare_route(&args, toolset).await;
        assert_eq!(prepared["ok"], true, "toolset {toolset}: {prepared}");
        let committed = run
            .commit_route(run.commit_args(args.clone(), &prepared), toolset)
            .await;
        assert_eq!(committed["ok"], true, "toolset {toolset}: {committed}");
        assert_eq!(run.control.sent().len(), 1);
        let line = trustline_ledger_key_xdr(source, "USD", source);
        assert!(
            run.oracle_control
                .ledger_keys
                .lock()
                .unwrap()
                .contains(&line),
            "toolset {toolset}: the second endpoint is asked for the line"
        );

        // The account keeps its reserve and lacks one stroop of the fee.
        run.edit_source(|account| {
            account.balance = 10_000_099 + 5_000_000 * i64::from(account.num_sub_entries);
        });
        args["business_id"] = "issuer-without-fee".into();
        let refused = run.prepare_route(&args, toolset).await;
        assert_eq!(
            refused["error"]["code"], "ledger.insufficient_balance",
            "toolset {toolset}: {refused}"
        );

        run.grant(CONTRACT);
        args["destination"] = CONTRACT.into();
        args["asset"] = "native".into();
        args["amount_in_stroops"] = "100".into();
        args["business_id"] = "contract-without-cap".into();
        let refused = run.prepare_route(&args, toolset).await;
        assert_eq!(
            refused["error"]["code"], "validation.contract_transfer_fee_cap_required",
            "toolset {toolset}: {refused}"
        );
    }
}

/// A mainnet server that is not admitted, or whose admission is stale,
/// answers a contract call that no intake accepts with its mainnet refusal, not
/// the contract code, on the toolset route and on direct commit.
#[tokio::test]
#[serial_test::serial(keyring)]
#[serial_test::serial(clock)]
#[serial_test::serial]
async fn mainnet_refusals_precede_the_contract_payment_refusal() {
    use stellar_xdr::WriteXdr as _;
    let context = stellar_agent_core::sac_payment::SacPaymentContext::new(
        stellar_agent_core::profile::caip2::Caip2::Mainnet,
        stellar_agent_core::approval::IntentAsset::Native,
    )
    .unwrap();
    let mut transfer = stellar_agent_core::approval::fixtures::sac_transfer(&context);
    transfer.tx.memo = stellar_xdr::Memo::Id(1);
    let envelope = stellar_xdr::TransactionEnvelope::Tx(transfer)
        .to_xdr_base64(stellar_xdr::Limits::none())
        .unwrap();
    for (case, expected) in [
        (
            "not admitted",
            "network.protected_write_refused: protected writes require verified enablement",
        ),
        ("stale", "enablement or policy changed, restart the server"),
    ] {
        let mut run =
            Run::new_enforced("allow", "allow", &["propose-transaction", "sign-payment"]).await;
        if case == "not admitted" {
            run.f.server.enablement = None;
        } else {
            super::common::tests::mainnet::put(
                &stellar_agent_core::profile::schema::protections_enablement_entry_ref(
                    &run.f.server.profile.policy_window_state_key_id,
                ),
                "rotated-installation",
            );
        }
        let mut commit = Tool::Pay.prepare_args(&run.f);
        commit["destination"] = CONTRACT.into();
        commit["envelope_xdr"] = envelope.clone().into();
        commit["nonce"] = "A".repeat(64).into();
        commit["expires_at_unix_ms"] = 9_999_999_999_u64.into();
        let toolset = run
            .f
            .server
            .call_stellar_toolset_invoke(StellarToolsetInvokeArgs {
                toolset: TOOLSET.to_owned(),
                action: "stellar_pay_commit".to_owned(),
                chain_id: Some("stellar:mainnet".to_owned()),
                args: commit.clone(),
            })
            .await;
        commit["chain_id"] = "stellar:mainnet".into();
        let direct = run
            .f
            .server
            .call_stellar_pay_commit(serde_json::from_value(commit).unwrap())
            .await;
        for (route, result) in [("toolset", toolset), ("direct commit", direct)] {
            let refusal = match result {
                Ok(result) => {
                    let body = wire(&result);
                    format!("{} {}", body["error"]["code"], body["error"]["message"])
                }
                Err(error) => format!("protocol error: {}", error.message),
            };
            assert_eq!(
                refusal,
                format!("\"network.protected_write_refused\" \"{expected}\""),
                "{case}, {route}"
            );
        }
        assert!(run.control.sent().is_empty(), "{case}: nothing is sent");
    }
}

/// On an admitted mainnet profile both toolset payment actions refuse a W
/// (muxed contract) recipient with and without a memo, after admission and
/// before the outer gate, any approval, record, nonce read, or send.
#[tokio::test]
#[serial_test::serial(keyring)]
#[serial_test::serial(clock)]
#[serial_test::serial]
async fn public_muxed_contract_payment_refuses_after_mainnet_admission() {
    let run = Run::new_enforced("allow", "allow", &["propose-transaction", "sign-payment"]).await;
    let destination =
        stellar_agent_test_support::xdr_fixtures::muxed_contract_address().to_string();
    let nonce_reads = run.f.nonce_reads.load(Ordering::SeqCst);
    for (with_memo, expected) in [
        (false, "\"validation.contract_payment_unavailable\""),
        (true, "\"validation.contract_payment_memo_unsupported\""),
    ] {
        let mut prepare = Tool::Pay.prepare_args(&run.f);
        prepare["destination"] = destination.clone().into();
        if with_memo {
            prepare["memo_text"] = "memo".into();
        }
        let mut commit = prepare.clone();
        commit["nonce"] = "A".repeat(64).into();
        commit["expires_at_unix_ms"] = 9_999_999_999_u64.into();
        for (action, presented) in [("stellar_pay", prepare), ("stellar_pay_commit", commit)] {
            let code = match run
                .f
                .server
                .call_stellar_toolset_invoke(StellarToolsetInvokeArgs {
                    toolset: TOOLSET.to_owned(),
                    action: action.to_owned(),
                    chain_id: Some("stellar:mainnet".to_owned()),
                    args: presented,
                })
                .await
            {
                Ok(result) => wire(&result)["error"]["code"].to_string(),
                Err(error) => format!("protocol error: {}", error.message),
            };
            assert_eq!(code, expected, "{action}, with_memo={with_memo}");
        }
    }
    assert!(run.pending().is_empty(), "nothing is queued");
    assert!(run.control.sent().is_empty(), "nothing is sent");
    assert!(authorizations(&run.f).is_empty(), "no authorization");
    assert_eq!(run.f.nonce_reads.load(Ordering::SeqCst), nonce_reads);
}

/// A mainnet server that is not admitted, or whose admission is stale,
/// answers a W recipient with its mainnet refusal, not the contract code, on
/// the toolset route and on direct commit.
#[tokio::test]
#[serial_test::serial(keyring)]
#[serial_test::serial(clock)]
#[serial_test::serial]
async fn mainnet_refusals_precede_the_muxed_contract_payment_refusal() {
    let destination =
        stellar_agent_test_support::xdr_fixtures::muxed_contract_address().to_string();
    for (case, expected) in [
        (
            "not admitted",
            "network.protected_write_refused: protected writes require verified enablement",
        ),
        ("stale", "enablement or policy changed, restart the server"),
    ] {
        let mut run =
            Run::new_enforced("allow", "allow", &["propose-transaction", "sign-payment"]).await;
        if case == "not admitted" {
            run.f.server.enablement = None;
        } else {
            super::common::tests::mainnet::put(
                &stellar_agent_core::profile::schema::protections_enablement_entry_ref(
                    &run.f.server.profile.policy_window_state_key_id,
                ),
                "rotated-installation",
            );
        }
        let mut commit = Tool::Pay.prepare_args(&run.f);
        commit["destination"] = destination.clone().into();
        commit["nonce"] = "A".repeat(64).into();
        commit["expires_at_unix_ms"] = 9_999_999_999_u64.into();
        let toolset = run
            .f
            .server
            .call_stellar_toolset_invoke(StellarToolsetInvokeArgs {
                toolset: TOOLSET.to_owned(),
                action: "stellar_pay_commit".to_owned(),
                chain_id: Some("stellar:mainnet".to_owned()),
                args: commit.clone(),
            })
            .await;
        commit["chain_id"] = "stellar:mainnet".into();
        let direct = run
            .f
            .server
            .call_stellar_pay_commit(serde_json::from_value(commit).unwrap())
            .await;
        for (route, result) in [("toolset", toolset), ("direct commit", direct)] {
            let refusal = match result {
                Ok(result) => {
                    let body = wire(&result);
                    format!("{} {}", body["error"]["code"], body["error"]["message"])
                }
                Err(error) => format!("protocol error: {}", error.message),
            };
            assert_eq!(
                refusal,
                format!("\"network.protected_write_refused\" \"{expected}\""),
                "{case}, {route}"
            );
        }
        assert!(run.control.sent().is_empty(), "{case}: nothing is sent");
    }
}

/// A toolset payment commit on mainnet keeps the commit floor rule: a floor
/// on `stellar_pay` alone refuses the commit with `account.unread`, nothing
/// is sent or minted; equal floors on both names commit and submit once.
#[tokio::test]
#[serial_test::serial(keyring)]
#[serial_test::serial(clock)]
#[serial_test::serial]
async fn toolset_commit_keeps_the_commit_floor_rule() {
    use super::common::tests::mainnet::{cover_native_history, with_floor};
    for (names, ok) in [
        (&["stellar_pay"][..], false),
        (&["stellar_pay", "stellar_pay_commit"][..], true),
    ] {
        let run = Run::with_policy(
            "allow",
            "allow",
            &["propose-transaction", "sign-payment"],
            |raw| {
                names
                    .iter()
                    .fold(raw, |raw, name| with_floor(&raw, name, 1))
            },
        )
        .await;
        cover_native_history(&run.f);
        let args = Tool::Pay.prepare_args(&run.f);
        let prepared = wire(&Tool::Pay.prepare(&run.f.server, &args).await);
        assert_eq!(prepared["ok"], true, "{names:?}: {prepared}");
        run.grant(args["destination"].as_str().unwrap());
        let commit = run.commit_args(args, &prepared);
        let result = run.invoke("stellar_pay_commit", commit).await;
        if ok {
            assert_eq!(result["ok"], true, "{names:?}: {result}");
            assert_eq!(run.control.sent().len(), 1, "{names:?}: submitted once");
            assert_eq!(authorizations(&run.f).len(), 1, "{names:?}");
        } else {
            assert_eq!(
                result["error"]["code"], "account.unread",
                "{names:?}: {result}"
            );
            assert!(run.control.sent().is_empty(), "{names:?}: nothing sent");
            assert!(
                authorizations(&run.f).is_empty(),
                "{names:?}: nothing minted"
            );
        }
    }
}

#[tokio::test]
#[serial_test::serial(keyring)]
#[serial_test::serial(clock)]
#[serial_test::serial]
async fn restricted_resolution_binds_inner_and_outer_floors() {
    use super::common::tests::mainnet::{cover_native_history, with_floor};
    async fn source_reads(run: &Run) -> usize {
        let key = stellar_agent_test_support::xdr_fixtures::account_ledger_key_xdr(
            run.f.envelope.source(),
        );
        run._primary
            .received_requests()
            .await
            .unwrap()
            .iter()
            .filter(|request| {
                let body: Value = serde_json::from_slice(&request.body).unwrap();
                body["method"] == "getLedgerEntries"
                    && body["params"]["keys"]
                        .as_array()
                        .is_some_and(|keys| keys.iter().any(|entry| entry == &key))
            })
            .count()
    }
    for toolset_prepare in [false, true] {
        let mut baseline = None;
        for (inner, outer) in [
            (None, None),
            (Some(1), None),
            (None, Some(1)),
            (Some(1), Some(1)),
            (Some(2), Some(1)),
            (Some(1), Some(2)),
        ] {
            let run = Run::with_policy(
                "allow",
                "allow",
                &["propose-transaction", "sign-payment"],
                |mut raw| {
                    if let Some(minimum) = inner {
                        raw = with_floor(&raw, "stellar_pay_commit", minimum);
                    }
                    if let Some(minimum) = outer {
                        raw = with_floor(&raw, "stellar_toolset_invoke", minimum);
                    }
                    raw
                },
            )
            .await;
            cover_native_history(&run.f);
            let args = Tool::Pay.prepare_args(&run.f);
            let before = source_reads(&run).await;
            let prepared = run.prepare_route(&args, toolset_prepare).await;
            assert_eq!(prepared["ok"], true, "{inner:?}/{outer:?}: {prepared}");
            let after_prepare = source_reads(&run).await;
            run.grant(args["destination"].as_str().unwrap());
            let result = run
                .invoke("stellar_pay_commit", run.commit_args(args, &prepared))
                .await;
            assert_eq!(result["ok"], true, "a funded outer floor admits: {result}");
            assert_eq!(authorizations(&run.f).len(), 1);
            assert_eq!(run.control.sent().len(), 1);
            let prepare_reads = after_prepare - before;
            let commit_reads = source_reads(&run).await - after_prepare;
            if let Some((ordinary_prepare, ordinary_commit)) = baseline {
                let selected_prepare = inner.is_some() || (toolset_prepare && outer.is_some());
                assert_eq!(
                    prepare_reads,
                    ordinary_prepare + usize::from(selected_prepare),
                    "one selected prepare floor workflow"
                );
                assert_eq!(
                    commit_reads,
                    ordinary_commit + 2,
                    "one surface floor and one resolver floor workflow"
                );
            } else {
                assert!(
                    prepare_reads > 0 && commit_reads > 0,
                    "ordinary source reads are separate"
                );
                baseline = Some((prepare_reads, commit_reads));
            }
        }
    }
}

/// A direct canonical payment commit does not select `stellar_toolset_invoke`
/// for its floor read. With a balance floor only on the outer toolset rule and
/// no native history coverage, the direct commit succeeds with no floor read.
#[tokio::test]
#[serial_test::serial(keyring)]
#[serial_test::serial(clock)]
#[serial_test::serial]
async fn direct_canonical_commit_does_not_select_outer_toolset_floor() {
    use super::common::tests::mainnet::with_floor;
    let run = Run::with_policy(
        "allow",
        "allow",
        &["propose-transaction", "sign-payment"],
        |raw| with_floor(&raw, "stellar_toolset_invoke", 1),
    )
    .await;
    let args = Tool::Pay.prepare_args(&run.f);
    let prepared = run.prepare_route(&args, false).await;
    assert_eq!(prepared["ok"], true, "{prepared}");
    let health_before = run.control.count("getHealth");
    let result = run
        .commit_route(run.commit_args(args, &prepared), false)
        .await;
    assert_eq!(
        result["ok"], true,
        "a direct canonical commit ignores an outer-only toolset floor: {result}"
    );
    assert_eq!(authorizations(&run.f).len(), 1);
    assert_eq!(run.control.sent().len(), 1);
    assert_eq!(
        run.control.count("getHealth") - health_before,
        3,
        "entry, canonical rebuild, and late pre-sign readiness only; no floor read"
    );
}

/// A canonical toolset payment commit evaluates an outer-only or stricter outer
/// balance floor against the observed floor source and refuses with
/// `account.floor_refused` when the balance cannot cover it.
#[tokio::test]
#[serial_test::serial(keyring)]
#[serial_test::serial(clock)]
#[serial_test::serial]
async fn restricted_canonical_commit_refuses_unfunded_outer_floor() {
    use super::common::tests::mainnet::{cover_native_history, with_floor};
    const UNFUNDED: i64 = 1_000_000_000_000;
    for inner in [None, Some(1)] {
        let run = Run::with_policy(
            "allow",
            "allow",
            &["propose-transaction", "sign-payment"],
            |mut raw| {
                if let Some(minimum) = inner {
                    raw = with_floor(&raw, "stellar_pay_commit", minimum);
                }
                with_floor(&raw, "stellar_toolset_invoke", UNFUNDED)
            },
        )
        .await;
        cover_native_history(&run.f);
        let args = Tool::Pay.prepare_args(&run.f);
        let prepared = run.prepare_route(&args, false).await;
        assert_eq!(prepared["ok"], true, "{inner:?}: {prepared}");
        run.grant(args["destination"].as_str().unwrap());
        let result = run
            .invoke("stellar_pay_commit", run.commit_args(args, &prepared))
            .await;
        assert_eq!(
            result["error"]["code"], "account.floor_refused",
            "{inner:?}: {result}"
        );
        assert!(
            authorizations(&run.f).is_empty(),
            "{inner:?}: nothing minted"
        );
        assert!(run.control.sent().is_empty(), "{inner:?}: nothing sent");
    }
}

/// A primary that inflates the balance in every floor read, and reports the
/// true one only for the witness of the commit, moves nothing below the floor. The confirmed balance decides, on the direct route and under the
/// outer rule of the toolset route.
#[tokio::test]
#[serial_test::serial(keyring)]
#[serial_test::serial(clock)]
#[serial_test::serial]
async fn a_commit_floor_decides_on_the_confirmed_balance() {
    use super::common::tests::mainnet::{cover_native_history, with_floor};
    // 100 000 000 000 stroops minus the payment of 10 and its fee of 100.
    const LEFT: i64 = 99_999_999_890;
    /// The readiness check of the canonical rebuild, whose account read the
    /// witness compares. The entry check precedes it; the floor reads of the
    /// surface and of the signing resolution follow.
    const REBUILD_CHECK: usize = 2;
    for toolset in [false, true] {
        for (minimum, code) in [(LEFT + 1, Some("account.floor_refused")), (LEFT, None)] {
            let label = format!("toolset {toolset}, minimum {minimum}");
            let tool = if toolset {
                "stellar_toolset_invoke"
            } else {
                "stellar_pay_commit"
            };
            let run = Run::with_policy(
                "allow",
                "allow",
                &["propose-transaction", "sign-payment"],
                |raw| with_floor(&raw, tool, minimum),
            )
            .await;
            cover_native_history(&run.f);
            let honest = run.edited_entries(|_| {});
            let inflated = run.edited_entries(|account| account.balance *= 2);
            *run.control.entries.lock().unwrap() = Some(inflated.clone());
            let args = Tool::Pay.prepare_args(&run.f);
            let prepared = run.prepare_route(&args, false).await;
            assert_eq!(prepared["ok"], true, "{label}: {prepared}");
            run.grant(args["destination"].as_str().unwrap());
            let checks = std::sync::atomic::AtomicUsize::new(0);
            let primary = run.control.clone();
            run.control.on_request(move |method| {
                if method == "getHealth" {
                    let entries = if checks.fetch_add(1, Ordering::SeqCst) + 1 == REBUILD_CHECK {
                        &honest
                    } else {
                        &inflated
                    };
                    *primary.entries.lock().unwrap() = Some(entries.clone());
                }
            });
            let result = run
                .commit_route(run.commit_args(args, &prepared), toolset)
                .await;
            assert_eq!(result["error"]["code"].as_str(), code, "{label}: {result}");
            let effects = usize::from(code.is_none());
            assert_eq!(authorizations(&run.f).len(), effects, "{label}");
            assert_eq!(run.control.sent().len(), effects, "{label}");
            assert_eq!(run.oracle_control.count("getLedgerEntries"), 1, "{label}");
        }
    }
}

/// A later matching rule's balance floor is shadowed once the first matching
/// rule decides: neither toolset preparation nor restricted commit reads or
/// checks the shadowed floor.
#[tokio::test]
#[serial_test::serial(keyring)]
#[serial_test::serial(clock)]
#[serial_test::serial]
async fn restricted_shadowed_later_rule_floor_adds_no_read_or_refusal() {
    const SHADOWED_FLOOR: i64 = 1_000_000_000_000;
    fn append_shadowed_floors(raw: &str) -> String {
        let mut doc = raw.parse::<toml_edit::DocumentMut>().unwrap();
        let rules = doc["rules"].as_array_of_tables_mut().unwrap();
        let clones: Vec<_> = rules
            .iter()
            .filter(|rule| {
                matches!(
                    rule.get("match")
                        .and_then(|m| m.get("tool"))
                        .and_then(toml_edit::Item::as_str),
                    Some("stellar_pay" | "stellar_pay_commit" | "stellar_toolset_invoke")
                )
            })
            .cloned()
            .collect();
        assert_eq!(clones.len(), 3);
        for mut shadowed in clones {
            let mut criterion = toml_edit::InlineTable::new();
            criterion.insert("kind", "balance_floor".into());
            criterion.insert("min_stroops", SHADOWED_FLOOR.to_string().into());
            shadowed["criteria"].as_array_mut().unwrap().push(criterion);
            rules.push(shadowed);
        }
        doc.to_string()
    }
    for toolset_prepare in [false, true] {
        let run = Run::with_policy(
            "allow",
            "allow",
            &["propose-transaction", "sign-payment"],
            |raw| append_shadowed_floors(&raw),
        )
        .await;
        // Native history is intentionally uncovered: any floor read would fail account.unread.
        let args = Tool::Pay.prepare_args(&run.f);
        let prepared = run.prepare_route(&args, toolset_prepare).await;
        assert_eq!(
            prepared["ok"], true,
            "toolset_prepare={toolset_prepare}: {prepared}"
        );
        run.grant(args["destination"].as_str().unwrap());
        let health_before = run.control.count("getHealth");
        let result = run
            .invoke("stellar_pay_commit", run.commit_args(args, &prepared))
            .await;
        assert_eq!(
            result["ok"], true,
            "toolset_prepare={toolset_prepare}: shadowed floor must not be read or enforced: {result}"
        );
        assert_eq!(authorizations(&run.f).len(), 1);
        assert_eq!(run.control.sent().len(), 1);
        assert_eq!(
            run.control.count("getHealth") - health_before,
            3,
            "entry, canonical rebuild, and late pre-sign readiness only; no floor read"
        );
    }
}

/// A live legacy envelope payment committed through `stellar_toolset_invoke`
/// selects the outer toolset floor and forwards the observed floor source to
/// the outer evaluation: a funded outer floor admits and an unfunded outer
/// floor refuses with `account.floor_refused`.
#[tokio::test]
#[serial_test::serial(keyring)]
#[serial_test::serial(clock)]
#[serial_test::serial]
async fn restricted_legacy_envelope_commit_enforces_outer_toolset_floor() {
    use super::common::tests::mainnet::{cover_native_history, with_floor};
    use stellar_agent_network::operation_entry::IdentityFacts;
    use stellar_agent_network::policy_state::{
        BusinessId, OperationKind, OperationStatus, OperationTool, SlotKind,
    };
    use stellar_xdr::{Limits, ReadXdr, TransactionEnvelope};

    const UNFUNDED: i64 = 1_000_000_000_000;
    for (inner, outer, admits) in [
        (None, Some(1), true),
        (None, Some(UNFUNDED), false),
        (Some(1), Some(2), true),
        (Some(1), Some(UNFUNDED), false),
    ] {
        let run = Run::with_policy(
            "allow",
            "allow",
            &["propose-transaction", "sign-payment"],
            |mut raw| {
                if let Some(minimum) = inner {
                    raw = with_floor(&raw, "stellar_pay_commit", minimum);
                }
                if let Some(minimum) = outer {
                    raw = with_floor(&raw, "stellar_toolset_invoke", minimum);
                }
                raw
            },
        )
        .await;
        cover_native_history(&run.f);

        // Seed a retained pre-canonical legacy envelope record and prepare it
        // through direct `stellar_pay` so `SlotKind::Envelope` is preserved
        // even when `stellar_toolset_invoke` carries an unfunded floor.
        let mut args = Tool::Pay.prepare_args(&run.f);
        let preview = run.prepare_route(&args, false).await;
        assert_eq!(preview["ok"], true, "{inner:?}/{outer:?}: {preview}");
        args["business_id"] = super::common::tests::fresh_business_id().into();
        let id = BusinessId::parse(args["business_id"].as_str().unwrap()).unwrap();
        let operation = run
            .f
            .server
            .classic_prepare_entry(
                id.clone(),
                stellar_agent_network::checked::CheckedConsumer::McpPay,
                run.f.envelope.source(),
                stellar_agent_network::fees::ClassicFeeChoice::Explicit(100),
                &stellar_xdr::Memo::None,
                IdentityFacts::Intent(stellar_agent_core::approval::IntentPayload::Pay {
                    destination: args["destination"].as_str().unwrap().to_owned(),
                    asset: stellar_agent_core::approval::IntentAsset::Native,
                    amount_stroops: 10,
                }),
            )
            .unwrap();
        run.f
            .server
            .prepared_envelope(
                Some(&operation),
                OperationTool::StellarPay,
                OperationKind::Pay,
                preview["data"]["envelope_xdr"].as_str().unwrap().to_owned(),
            )
            .unwrap();
        let prepared = run.prepare_route(&args, false).await;
        assert_eq!(prepared["ok"], true, "{inner:?}/{outer:?}: {prepared}");
        let status =
            OperationStatus::new(&run.f.server.window_store, run.f.server.security_profile());
        assert_eq!(
            status.view(&id).unwrap().unwrap().slot_kind,
            SlotKind::Envelope,
            "{inner:?}/{outer:?}: legacy record starts as SlotKind::Envelope"
        );

        run.grant(args["destination"].as_str().unwrap());
        let result = run
            .invoke("stellar_pay_commit", run.commit_args(args, &prepared))
            .await;
        assert_eq!(
            status.view(&id).unwrap().unwrap().slot_kind,
            SlotKind::Envelope,
            "{inner:?}/{outer:?}: legacy commit keeps SlotKind::Envelope"
        );
        if admits {
            assert_eq!(
                result["ok"], true,
                "{inner:?}/{outer:?}: funded outer floor must admit legacy envelope commit: {result}"
            );
            assert_eq!(authorizations(&run.f).len(), 1, "{inner:?}/{outer:?}");
            let sent = run.control.sent();
            assert_eq!(sent.len(), 1, "{inner:?}/{outer:?}");
            let TransactionEnvelope::Tx(sent_tx) =
                TransactionEnvelope::from_xdr_base64(&sent[0], Limits::none()).unwrap()
            else {
                panic!("classic")
            };
            let TransactionEnvelope::Tx(original_tx) = TransactionEnvelope::from_xdr_base64(
                prepared["data"]["envelope_xdr"].as_str().unwrap(),
                Limits::none(),
            )
            .unwrap() else {
                panic!("classic")
            };
            assert_eq!(
                sent_tx.tx, original_tx.tx,
                "{inner:?}/{outer:?}: submitted the retained legacy envelope verbatim"
            );
        } else {
            assert_eq!(
                result["error"]["code"], "account.floor_refused",
                "{inner:?}/{outer:?}: unfunded outer floor must refuse legacy envelope commit: {result}"
            );
            assert!(
                authorizations(&run.f).is_empty(),
                "{inner:?}/{outer:?}: nothing minted"
            );
            assert!(
                run.control.sent().is_empty(),
                "{inner:?}/{outer:?}: nothing sent"
            );
        }
    }
}

#[tokio::test]
#[serial_test::serial(keyring)]
#[serial_test::serial(clock)]
#[serial_test::serial]
async fn public_commit_is_unattended_or_queues_before_nonce_use() {
    for outer in ["allow", "require_approval", "deny"] {
        let run = Run::with_policy(
            outer,
            "allow",
            &["propose-transaction", "sign-payment"],
            |raw| outer_lifetime(&raw, 120),
        )
        .await;
        let args = Tool::Pay.prepare_args(&run.f);
        let prepared = wire(&Tool::Pay.prepare(&run.f.server, &args).await);
        assert_eq!(prepared["ok"], true, "{prepared}");
        assert!(prepared["data"]["approval"].is_null());
        run.grant(args["destination"].as_str().unwrap());
        let mut commit = run.commit_args(args.clone(), &prepared);
        let other = if outer == "require_approval" {
            let mut other = Tool::Pay.prepare_args(&run.f);
            other["amount_in_stroops"] = "9".into();
            let prepared = wire(&Tool::Pay.prepare(&run.f.server, &other).await);
            assert_eq!(prepared["ok"], true, "{prepared}");
            Some(run.commit_args(other, &prepared))
        } else {
            None
        };
        let nonce_reads = run.f.nonce_reads.load(Ordering::SeqCst);
        if let Some(other) = other.clone() {
            let mut invented = commit.clone();
            invented["nonce"] = "A".repeat(64).into();
            let mut other_envelope = other.clone();
            for field in ["nonce", "expires_at_unix_ms"] {
                other_envelope[field] = commit[field].clone();
            }
            let mut other_expiry = commit.clone();
            other_expiry["expires_at_unix_ms"] =
                (commit["expires_at_unix_ms"].as_u64().unwrap() + 1).into();
            for (case, presented) in [
                ("unknown nonce", invented),
                ("known nonce, other envelope", other_envelope),
                ("known nonce, other expiry", other_expiry),
            ] {
                let result = run.invoke("stellar_pay_commit", presented).await;
                assert_eq!(result["error"]["code"], "nonce.expired", "{case}: {result}");
                assert_eq!(
                    result["error"]["message"],
                    "nonce expired or invalid; re-simulate to obtain a fresh nonce",
                    "{case}: queue lookup keeps the ordinary commit refusal"
                );
                assert!(run.pending().is_empty(), "{case}: nothing is queued");
            }
        }
        if outer == "allow" {
            let identity = stellar_agent_core::profile::schema::signer_identity_entry_ref(
                &run.f.server.security_profile().mcp_signer_default,
            );
            let entry = keyring_core::Entry::new(&identity.service, &identity.account).unwrap();
            let enrolled = entry.get_password().unwrap();
            entry.delete_credential().unwrap();
            let refused = run.invoke("stellar_pay_commit", commit.clone()).await;
            assert!(
                refused["error"]["code"]
                    .as_str()
                    .unwrap()
                    .starts_with("auth."),
                "{refused}"
            );
            assert!(run.f.server.replay_window.lock().await.is_empty());
            entry.set_password(&enrolled).unwrap();
        }
        // An unknown nonce refuses on both routes alike and queues nothing.
        for toolset in [false, true] {
            let mut unknown = commit.clone();
            unknown["approval_nonce"] = "A".repeat(43).into();
            let refused = run.commit_route(unknown, toolset).await;
            let expected = if toolset && outer == "deny" {
                "policy.deny.explicit_rule_deny"
            } else {
                "policy.approval_required"
            };
            assert_eq!(refused["error"]["code"], expected, "{refused}");
            assert!(refused["error"]["details"].is_null(), "{refused}");
            assert!(run.pending().is_empty(), "nothing is queued");
        }
        let result = run.invoke("stellar_pay_commit", commit.clone()).await;
        if outer == "deny" {
            assert_eq!(
                result["error"]["code"], "policy.deny.explicit_rule_deny",
                "{result}"
            );
            assert!(run.pending().is_empty());
            assert!(run.control.sent().is_empty());
            assert!(authorizations(&run.f).is_empty());
            continue;
        }
        if outer == "require_approval" {
            assert_eq!(
                result["error"]["code"], "policy.approval_required",
                "{result}"
            );
            let first = run.pending();
            assert_eq!(first.len(), 1);
            assert_eq!(first[0].reason.as_deref(), Some("outer consent"));
            let operation = stellar_agent_network::policy_state::OperationStatus::new(
                &run.f.server.window_store,
                run.f.server.security_profile(),
            )
            .view(
                &stellar_agent_network::policy_state::BusinessId::parse(
                    commit["business_id"].as_str().unwrap(),
                )
                .unwrap(),
            )
            .unwrap()
            .unwrap();
            let waiting_end = operation.waiting_expires_at_ms.unwrap();
            assert_eq!(
                first[0].expires_at_unix_ms,
                (first[0].created_at_unix_ms + 120_000).min(waiting_end),
                "the queued end is the earlier of the outer 120 s consent and the operation's \
                 waiting end {waiting_end}"
            );
            let repeated = run.invoke("stellar_pay_commit", commit.clone()).await;
            assert_eq!(repeated["error"]["code"], "policy.approval_required");
            let retained = run.pending();
            assert_eq!(retained[0].approval_nonce, first[0].approval_nonce);
            assert_eq!(retained[0].expires_at_unix_ms, first[0].expires_at_unix_ms);
            assert!(run.f.server.replay_window.lock().await.is_empty());
            assert_eq!(
                run.f.nonce_reads.load(Ordering::SeqCst),
                nonce_reads,
                "queue lookup reads no nonce key"
            );
            assert!(authorizations(&run.f).is_empty());
            assert_eq!(run.f.seed_reads.load(Ordering::SeqCst), 0);
            assert!(run.control.sent().is_empty());
            commit["approval_nonce"] = first[0].approval_nonce.clone().into();
            assert_eq!(
                run.invoke("stellar_pay_commit", commit.clone()).await["error"]["code"],
                "policy.approval_required"
            );
            run.f.attest(&first[0]);
            let sent = run.invoke("stellar_pay_commit", commit.clone()).await;
            assert_eq!(sent["ok"], true, "{sent}");
        } else {
            assert_eq!(result["ok"], true, "{result}");
            assert!(run.pending().is_empty(), "Allow queues no payment consent");
        }
        assert_eq!(run.control.sent().len(), 1);
        assert_eq!(authorizations(&run.f).len(), 1);
        let replay = run.invoke("stellar_pay_commit", commit).await;
        assert_eq!(replay["data"]["status"], "replayed", "{replay}");
        assert_eq!(run.control.sent().len(), 1);
        if let Some(other) = other {
            // At its end the other preparation's entry is expired: the
            // commit refuses before queueing, after the first one completed.
            let end = other["expires_at_unix_ms"].as_u64().unwrap();
            let pending: Vec<_> = run
                .pending()
                .into_iter()
                .map(|entry| entry.approval_nonce)
                .collect();
            let clock = install_wall_clock(Arc::new(stellar_agent_core::timefmt::MockClock::new(
                move || Ok(end),
            )));
            let result = run.invoke("stellar_pay_commit", other).await;
            drop(clock);
            run.control.future_close_secs.store(0, Ordering::SeqCst);
            assert_eq!(
                result["error"]["code"], "nonce.expired",
                "expired entry: {result}"
            );
            assert_eq!(
                run.pending()
                    .into_iter()
                    .map(|entry| entry.approval_nonce)
                    .collect::<Vec<_>>(),
                pending,
                "expired entry: nothing is queued"
            );
            assert_eq!(run.control.sent().len(), 1);
        }
        drop(stellar_agent_toolsets_install::lock_toolsets(run.root.path()).unwrap());
    }
}

/// The policy `raw` with the lifetime of its outer `stellar_toolset_invoke`
/// approval rule set to `secs`. The canonical commit clips its fresh deadline
/// to the verified consent's execution end.
fn outer_lifetime(raw: &str, secs: i64) -> String {
    let mut doc = raw.parse::<toml_edit::DocumentMut>().unwrap();
    for rule in doc["rules"].as_array_of_tables_mut().unwrap().iter_mut() {
        if rule["match"]["tool"].as_str() == Some("stellar_toolset_invoke")
            && rule.contains_key("ttl_secs")
        {
            rule["ttl_secs"] = toml_edit::value(secs);
        }
    }
    doc.to_string()
}

/// The outer rule allows an unlisted payment until its retained budget is spent.
fn outer_budget(raw: &str) -> String {
    let mut doc = raw.parse::<toml_edit::DocumentMut>().unwrap();
    for rule in doc["rules"].as_array_of_tables_mut().unwrap().iter_mut() {
        if rule["match"]["tool"].as_str() == Some("stellar_toolset_invoke") {
            rule["decision"] = toml_edit::value("allow");
            rule.remove("reason");
            rule.remove("ttl_secs");
            for criterion in rule["criteria"].as_array_mut().unwrap().iter_mut() {
                let criterion = criterion.as_inline_table_mut().unwrap();
                if criterion["kind"].as_str() == Some("counterparty_allowlist") {
                    criterion.insert("allowlist", toml_edit::Array::new().into());
                    let mut budget = toml_edit::InlineTable::new();
                    for (key, value) in [("mode", "budget"), ("asset", "native"), ("window", "1d")]
                    {
                        budget.insert(key, value.into());
                    }
                    budget.insert("per_tx_stroops", 50_i64.into());
                    budget.insert("per_period_stroops", 100_i64.into());
                    criterion.insert("unlisted", budget.into());
                }
            }
        }
    }
    doc.to_string()
}

/// The operation a mainnet payment preparation opened under `args`'s
/// business id.
fn prepared_operation(run: &Run, args: &Value) -> stellar_agent_network::policy_state::OperationId {
    stellar_agent_network::policy_state::OperationStatus::new(
        &run.f.server.window_store,
        run.f.server.security_profile(),
    )
    .view(
        &stellar_agent_network::policy_state::BusinessId::parse(
            args["business_id"].as_str().unwrap(),
        )
        .unwrap(),
    )
    .unwrap()
    .expect("the preparation opens the operation record")
    .operation_id
}

/// A mainnet toolset commit that queues its consent opens one durable
/// approval record for the prepared operation, and proof delivery reads
/// that record while consent evidence is enforced.
#[tokio::test]
#[serial_test::serial(keyring)]
#[serial_test::serial(clock)]
#[serial_test::serial]
async fn public_commit_queue_opens_the_durable_record_proof_delivery_reads() {
    use stellar_agent_core::approval::witness::ApprovedKind;
    use stellar_agent_network::policy_state::approvals::{
        ConsentDeliveryV1, ConsentEvidenceEnforcementGuard, VerifiedConsentDelivery,
        seed_existing_consent_delivery_for_test,
    };
    use stellar_agent_network::policy_state::{ApprovalState, ApprovalStatus};
    let run = Run::with_policy(
        "require_approval",
        "allow",
        &["propose-transaction", "sign-payment"],
        |raw| outer_lifetime(&raw, 120),
    )
    .await;
    let name = run.f.server.profile_name_for_approval();
    let enforced = ConsentEvidenceEnforcementGuard::new(&name, ApprovedKind::Payment);
    let args = Tool::Pay.prepare_args(&run.f);
    let prepared = wire(&Tool::Pay.prepare(&run.f.server, &args).await);
    assert_eq!(prepared["ok"], true, "{prepared}");
    assert!(prepared["data"]["approval"].is_null());
    let operation = prepared_operation(&run, &args);
    run.grant(args["destination"].as_str().unwrap());
    let mut commit = run.commit_args(args.clone(), &prepared);
    let queued = run.invoke("stellar_pay_commit", commit.clone()).await;
    assert_eq!(
        queued["error"]["code"], "policy.approval_required",
        "{queued}"
    );
    let entries = run.pending();
    assert_eq!(entries.len(), 1);
    let status =
        || ApprovalStatus::new(&run.f.server.window_store, run.f.server.security_profile());
    let record = status()
        .find_by_nonce(&entries[0].approval_nonce)
        .unwrap()
        .map(|view| view.record);
    assert!(
        record.is_some(),
        "the commit-time queue opens the durable approval record"
    );
    let record = record.unwrap();
    assert_eq!(
        record.operation_id, operation,
        "the record names the prepared operation"
    );
    assert_eq!(record.kind, ApprovedKind::Payment);
    assert_eq!(record.state, ApprovalState::Pending);
    assert_eq!(
        (record.created_at_ms, record.waiting_expires_at_ms),
        (entries[0].created_at_unix_ms, entries[0].expires_at_unix_ms)
    );
    assert_eq!(
        status()
            .find_by_operation(operation)
            .unwrap()
            .map(|view| view.record.nonce),
        Some(entries[0].approval_nonce.clone()),
        "one durable record per queued approval"
    );
    let repeated = run.invoke("stellar_pay_commit", commit.clone()).await;
    assert_eq!(repeated["error"]["code"], "policy.approval_required");
    assert_eq!(run.pending().len(), 1);
    assert_eq!(
        run.pending()[0].approval_nonce,
        entries[0].approval_nonce,
        "the repeat reuses the linked entry"
    );
    assert!(run.control.sent().is_empty());
    assert!(authorizations(&run.f).is_empty());

    commit["approval_nonce"] = entries[0].approval_nonce.clone().into();
    run.f.attest(&entries[0]);
    assert!(
        status()
            .find_by_nonce(&entries[0].approval_nonce)
            .unwrap()
            .unwrap()
            .record
            .consent
            .is_some(),
        "the operator's consent completes the durable record"
    );
    let witness = {
        use base64::Engine as _;
        let inbox = PendingApprovalStore::open(
            run.f
                .server
                .resolve_approval_dir()
                .unwrap()
                .join("operator.toml"),
        )
        .unwrap();
        // A direct preparation opens a canonical record, so the approval is
        // the consent to its stored intent, which the commit verifies with the
        // intent and its decision.
        let policy = run.f.server.current_protected_policy().unwrap();
        let id = stellar_agent_network::policy_state::BusinessId::parse(
            args["business_id"].as_str().unwrap(),
        )
        .unwrap();
        let stored = stellar_agent_network::policy_state::OperationStatus::new(
            &run.f.server.window_store,
            run.f.server.security_profile(),
        )
        .view(&id)
        .unwrap()
        .unwrap();
        assert_eq!(
            stored.slot_kind,
            stellar_agent_network::policy_state::SlotKind::Canonical
        );
        let intent = run
            .f
            .server
            .canonical_commit_target(
                policy,
                id,
                args["source"].as_str().unwrap(),
                stellar_agent_network::policy_state::OperationKind::Pay,
                |_| true,
                |_| true,
            )
            .unwrap_or_else(|_| panic!("the canonical record resumes"))
            .intent;
        assert_eq!(*intent.digest().as_bytes(), stored.intent_digest);
        let decision = stellar_agent_core::protected::decision::ProtectedDecision::for_test(
            stellar_agent_core::policy::Decision::RequireApproval(
                stellar_agent_core::policy::ApprovalRequest::new(String::new(), 0),
            ),
            None,
            policy.digest(),
            0,
            0,
            &name,
            run.f.server.security_profile().chain_id.caip2_str(),
            now_unix_ms().unwrap(),
            entries[0].expires_at_unix_ms - entries[0].created_at_unix_ms,
            stellar_agent_core::protected::decision::AuthorityScope::Classic,
        );
        stellar_agent_core::approval::witness::verify_intent_approval(
            &inbox,
            run.f.server.security_profile(),
            &name,
            &entries[0].approval_nonce,
            &base64::engine::general_purpose::URL_SAFE_NO_PAD
                .decode(
                    inbox
                        .get(&entries[0].approval_nonce)
                        .unwrap()
                        .attestation_blob_b64
                        .as_ref()
                        .unwrap(),
                )
                .unwrap()
                .try_into()
                .unwrap(),
            &intent,
            &decision,
            policy,
            now_unix_ms().unwrap(),
        )
        .unwrap()
    };
    // The fixture's legacy attestation records no delivery, so the fixture
    // seeds the record's direct-anchored delivery facts.
    run.f
        .server
        .approval_step(|recorder| {
            seed_existing_consent_delivery_for_test(
                recorder,
                record.id,
                None,
                ConsentDeliveryV1::direct_anchored(record.id),
            )
            .map_err(stellar_agent_network::operation_entry::operation_refusal)
        })
        .unwrap();
    let delivery = status().consent_delivery(&witness);
    assert!(
        matches!(
            delivery,
            Ok(VerifiedConsentDelivery::DirectAnchored { identity }) if identity == record.id
        ),
        "proof delivery reads the durable record: {delivery:?}"
    );
    let fault = stellar_agent_network::operation_entry::consent_test_seam::refuse_once(
        &name,
        stellar_agent_network::operation_entry::consent_test_seam::Stage::Delivery,
    );
    let refused = run.invoke("stellar_pay_commit", commit.clone()).await;
    assert!(
        fault.was_used(),
        "the toolset commit reaches shared delivery: {refused}"
    );
    assert_eq!(
        refused["error"]["code"], "policy.approval_required",
        "{refused}"
    );
    assert_eq!(run.f.seed_reads.load(Ordering::SeqCst), 0);
    assert!(run.control.sent().is_empty());
    assert!(authorizations(&run.f).is_empty());
    drop(enforced);
    let sent = run.invoke("stellar_pay_commit", commit).await;
    assert_eq!(sent["ok"], true, "{sent}");
    assert_eq!(run.control.sent().len(), 1);
    assert_eq!(authorizations(&run.f).len(), 1);
}

/// A store failure while the mainnet toolset commit queues its consent
/// refuses with the direct preparation's store refusal and queues nothing.
#[tokio::test]
#[serial_test::serial(keyring)]
#[serial_test::serial(clock)]
#[serial_test::serial]
async fn public_commit_queue_store_failure_refuses_without_queueing() {
    let run = Run::new(
        "require_approval",
        "allow",
        &["propose-transaction", "sign-payment"],
    )
    .await;
    let args = Tool::Pay.prepare_args(&run.f);
    let prepared = wire(&Tool::Pay.prepare(&run.f.server, &args).await);
    assert_eq!(prepared["ok"], true, "{prepared}");
    let operation = prepared_operation(&run, &args);
    run.grant(args["destination"].as_str().unwrap());
    let commit = run.commit_args(args.clone(), &prepared);
    // Another payment's toolset preparation supplies the entry the store
    // is filled with, so every one of the 4,096 entries is live.
    let mut other = Tool::Pay.prepare_args(&run.f);
    other["amount_in_stroops"] = "9".into();
    let other = run.invoke("stellar_pay", other).await;
    assert_eq!(other["ok"], true, "{other}");
    let path = run
        .f
        .server
        .resolve_approval_dir()
        .unwrap()
        .join("operator.toml");
    let mut file: toml_edit::DocumentMut = std::fs::read_to_string(&path).unwrap().parse().unwrap();
    let template = file["pending"][0].as_table().unwrap().clone();
    let entries = file["pending"].as_array_of_tables_mut().unwrap();
    while entries.len() < 4096 {
        let mut entry = template.clone();
        entry["approval_nonce"] = toml_edit::value(format!("capacity{:014}", entries.len()));
        entries.push(entry);
    }
    let bytes = file.to_string();
    std::fs::write(&path, &bytes).unwrap();

    let refused = run
        .f
        .server
        .call_stellar_toolset_invoke(StellarToolsetInvokeArgs {
            toolset: TOOLSET.into(),
            action: "stellar_pay_commit".into(),
            chain_id: Some("stellar:mainnet".into()),
            args: commit,
        })
        .await
        .map(|result| wire(&result))
        .map_err(|error| error.message.to_string());
    assert_eq!(
        refused,
        Err(
            "approval.store_error: pending approval store full: maximum 4096 entries reached; \
             retained payment bindings occupy capacity until their retention ends, and \
             `stellar-agent approve gc --profile operator` frees them afterward"
                .to_owned()
        ),
        "the commit-time queue refuses with the store refusal"
    );
    assert_eq!(std::fs::read_to_string(&path).unwrap(), bytes);
    assert_eq!(PendingApprovalStore::open(path).unwrap().len(), 4096);
    assert!(
        stellar_agent_network::policy_state::ApprovalStatus::new(
            &run.f.server.window_store,
            run.f.server.security_profile(),
        )
        .find_by_operation(operation)
        .unwrap()
        .is_none(),
        "no durable record opens"
    );
    assert!(run.f.server.replay_window.lock().await.is_empty());
    assert!(authorizations(&run.f).is_empty());
    assert!(run.control.sent().is_empty());
}

/// A mainnet toolset commit hands its grant lease to submission: during the
/// send and the confirmation, grant revocation and the install lock refuse
/// busy with the grant bytes unchanged. The detached restriction drops once,
/// after the awaited outcome report ended the operation's attempt, with both
/// writers still refused at that moment; both succeed once the commit
/// returns.
#[tokio::test]
#[serial_test::serial(keyring)]
#[serial_test::serial(clock)]
#[serial_test::serial]
async fn public_mainnet_commit_holds_the_lease_through_submission() {
    use stellar_agent_network::policy_state::{BusinessId, OperationState, OperationStatus};
    for first in [false, true] {
        let mut run =
            Run::new_enforced("allow", "allow", &["propose-transaction", "sign-payment"]).await;
        let args = Tool::Pay.prepare_args(&run.f);
        let business = BusinessId::parse(args["business_id"].as_str().unwrap()).unwrap();
        let prepared = run.prepare_route(&args, first).await;
        assert_eq!(prepared["ok"], true, "{prepared}");
        run.grant(args["destination"].as_str().unwrap());
        run.source_sequence(8);
        let commit = run.commit_args(args, &prepared);
        let seen = Arc::new(std::sync::Mutex::new(Vec::new()));
        let observed = Arc::clone(&seen);
        let root = run.root.path().to_owned();
        let grants = run.grants.clone();
        let writers = move || {
            let before = std::fs::read(&grants).unwrap();
            let revoke = stellar_agent_core::approval::ToolsetGrantStore::open(
                grants.clone(),
                now_unix_ms().unwrap(),
            )
            .and_then(|mut store| store.revoke_toolset(TOOLSET));
            let install = stellar_agent_toolsets_install::lock_toolsets(&root);
            [
                matches!(
                    revoke,
                    Err(stellar_agent_core::approval::ApprovalError::WriterLocked)
                ),
                matches!(
                    install,
                    Err(stellar_agent_toolsets_install::ToolsetInstallError::Busy)
                ),
                std::fs::read(&grants).unwrap() == before,
            ]
        };
        let at_request = writers.clone();
        *run.control.on_request.lock().unwrap() = Some(Arc::new(move |method: &str| {
            if matches!(method, "sendTransaction" | "getTransaction") {
                observed
                    .lock()
                    .unwrap()
                    .push((method.to_owned(), at_request()));
            }
        }));
        let at_release = Arc::new(std::sync::Mutex::new(Vec::new()));
        let released = Arc::clone(&at_release);
        let (store, profile) = (
            run.f.server.window_store.clone(),
            run.f.server.security_profile().clone(),
        );
        run.f
            .server
            .set_toolset_lease_release_probe_for_test(Arc::new(move || {
                let state = OperationStatus::new(&store, &profile)
                    .view(&business)
                    .unwrap()
                    .map(|operation| operation.state);
                released.lock().unwrap().push((state, writers()));
            }));
        let result = run.invoke("stellar_pay_commit", commit).await;
        *run.control.on_request.lock().unwrap() = None;
        assert_eq!(result["ok"], true, "{result}");
        assert_eq!(run.control.sent().len(), 1);
        let seen = seen.lock().unwrap().clone();
        let mut methods: Vec<&str> = seen.iter().map(|(method, _)| method.as_str()).collect();
        methods.dedup();
        assert_eq!(methods, ["sendTransaction", "getTransaction"], "{seen:?}");
        assert!(
            seen.iter().all(|(_, held)| *held == [true, true, true]),
            "the lease holds off revocation and install, with unchanged grant bytes, during the send and the confirmation: {seen:?}"
        );
        assert_eq!(
            *at_release.lock().unwrap(),
            vec![(Some(OperationState::SentOutcomeUnknown), [true, true, true])],
            "the restriction drops once, after the outcome report ended the attempt, while it still holds"
        );
        let mut store = stellar_agent_core::approval::ToolsetGrantStore::open(
            run.grants.clone(),
            now_unix_ms().unwrap(),
        )
        .unwrap();
        assert_eq!(store.revoke_toolset(TOOLSET).unwrap(), 1);
        drop(stellar_agent_toolsets_install::lock_toolsets(run.root.path()).unwrap());
    }
}

#[tokio::test]
#[serial_test::serial(keyring)]
#[serial_test::serial(clock)]
#[serial_test::serial]
async fn exact_payment_actions_require_complete_mainnet_context() {
    for missing in [
        "engine",
        "policy",
        "enablement",
        "context",
        "profiles",
        "oracle",
        "profile selection",
        "rotated enablement",
        "stale policy",
        "unsigned policy",
    ] {
        let mut run = Run::new(
            "allow",
            "allow",
            &["propose-transaction", "sign-payment", "sign-rule-create"],
        )
        .await;
        let args = Tool::Pay.prepare_args(&run.f);
        let prepared = wire(&Tool::Pay.prepare(&run.f.server, &args).await);
        assert_eq!(prepared["ok"], true, "{prepared}");
        let commit = run.commit_args(args.clone(), &prepared);
        match missing {
            "engine" => {
                let mut profile = (*run.f.server.profile).clone();
                profile.policy.engine = stellar_agent_core::profile::schema::PolicyEngineKind::Noop;
                run.f.server.profile = Arc::new(profile);
            }
            "policy" => run.f.server.verified_policy = None,
            "enablement" => run.f.server.enablement = None,
            "context" => run.f.server.write_context = None,
            "profiles" => run.f.server.profiles_dir = None,
            "oracle" => {
                let mut profile = (*run.f.server.profile).clone();
                profile.oracle_provider_url = None;
                profile.providers.as_mut().unwrap().oracle = None;
                let profiles = run.f.server.profiles_dir.as_ref().unwrap();
                stellar_agent_core::profile::loader::save_to_dir("operator", &profile, profiles)
                    .unwrap();
                let context = stellar_agent_network::NetworkContext::mainnet_write(
                    &profile,
                    run.f.server.selection.as_ref().unwrap(),
                    profiles,
                    stellar_agent_network::CheckedEndpointFlags {
                        network: None,
                        rpc_url: false,
                        secondary_rpc_url: false,
                    },
                )
                .unwrap();
                run.f.server.write_context =
                    Some(Arc::new(crate::server::WriteContext::Mainnet(context)));
            }
            "profile selection" => {
                run.f.server.selection.as_mut().unwrap().name = "different-profile".to_owned();
            }
            "rotated enablement" => super::common::tests::mainnet::put(
                &stellar_agent_core::profile::schema::protections_enablement_entry_ref(
                    &run.f.server.profile.policy_window_state_key_id,
                ),
                "rotated-installation",
            ),
            "stale policy" => {
                Fixture::write_policy(&run.f.raw.replace("sequence = 7", "sequence = 8"));
            }
            "unsigned policy" => {
                let path = run.f.server.policy_path.as_ref().unwrap();
                let raw = std::fs::read_to_string(path).unwrap();
                let mut doc = raw.parse::<toml_edit::DocumentMut>().unwrap();
                doc.remove("signature");
                std::fs::write(path, doc.to_string()).unwrap();
            }
            _ => unreachable!(),
        }
        let reads = run.control.methods().len() + run.oracle_control.methods().len();
        let nonces = run.f.nonce_reads.load(Ordering::SeqCst);
        for action in ["stellar_pay_commit", "stellar_pay"] {
            let payload = if action == "stellar_pay" {
                args.clone()
            } else {
                commit.clone()
            };
            let result = run
                .f
                .server
                .call_stellar_toolset_invoke(StellarToolsetInvokeArgs {
                    toolset: TOOLSET.to_owned(),
                    action: action.to_owned(),
                    chain_id: Some("stellar:mainnet".to_owned()),
                    args: payload,
                })
                .await;
            assert!(
                result.is_ok(),
                "{missing}/{action}: admission refuses before grant resolution: {result:?}"
            );
            let result = wire(&result.unwrap());
            assert_eq!(
                result["error"]["code"],
                if missing == "oracle" {
                    "profile.protected_oracle_required"
                } else {
                    "network.protected_write_refused"
                },
                "{missing}/{action}: {result}"
            );
        }
        assert!(run.pending().is_empty());
        assert!(!run.grants.exists());
        assert!(run.control.sent().is_empty());
        assert_eq!(run.f.seed_reads.load(Ordering::SeqCst), 0);
        assert!(authorizations(&run.f).is_empty());
        assert_eq!(run.f.nonce_reads.load(Ordering::SeqCst), nonces);
        assert_eq!(
            run.control.methods().len() + run.oracle_control.methods().len(),
            reads,
            "{missing}: admission performs no action reads"
        );
    }
    let mut run = Run::new(
        "allow",
        "allow",
        &[
            "propose-transaction",
            "read-balance",
            "sign-payment",
            "sign-rule-create",
        ],
    )
    .await;
    // The mainnet loader requires a destination allowlist on the outer rule,
    // which the raw names alone cannot satisfy. A signed criteria-free outer
    // Allow rule is therefore substituted below the validator, so the outer
    // gate allows and the mainnet action check decides.
    let loaded = run.f.server.verified_policy.clone();
    {
        use ed25519_dalek::Signer as _;
        let verified = loaded.clone().unwrap();
        let body = "version = 2\nscope = \"profile:operator\"\nsequence = 7\n\
                    [[rules]]\nmatch = { tool = \"stellar_toolset_invoke\", chain = \"stellar:mainnet\" }\n\
                    criteria = []\ndecision = \"allow\"\n";
        let owner = ed25519_dalek::SigningKey::from_bytes(&[11; 32]);
        let signature = owner.sign(&stellar_agent_core::policy::v1::signature::digest(
            &stellar_agent_core::policy::v1::canonical::canonical_bytes(body).unwrap(),
        ));
        let signed = format!(
            "{body}\n[signature]\nowner_id = \"{}\"\nsig = \"{}\"\n",
            stellar_strkey::ed25519::PublicKey(owner.verifying_key().to_bytes()),
            stellar_agent_core::hex::encode(&signature.to_bytes())
        );
        let document = stellar_agent_core::policy::v1::loader::load_signed_policy_text(
            &signed,
            "operator",
            &owner.verifying_key().to_bytes(),
            stellar_agent_core::profile::caip2::MAINNET_PASSPHRASE,
        )
        .unwrap();
        run.f.server.verified_policy = Some(Arc::new(
            verified.with_engine_for_test(Arc::new(
                stellar_agent_core::policy::v1::PolicyEngineV1::new(
                    document,
                    "operator".to_owned(),
                )
                .with_policy_digest_for_test(verified.digest()),
            )),
        ));
    }
    let reads = run.control.methods().len() + run.oracle_control.methods().len();
    let read_only = run
        .f
        .server
        .call_stellar_toolset_invoke(StellarToolsetInvokeArgs {
            toolset: TOOLSET.to_owned(),
            action: "stellar_balances".to_owned(),
            chain_id: Some("stellar:mainnet".to_owned()),
            args: serde_json::json!({
                "chain_id": "stellar:mainnet",
                "account_id": run.f.envelope.source(),
            }),
        })
        .await
        .map(|result| wire(&result))
        .map_err(|error| error.message.to_string());
    assert_eq!(
        read_only.as_ref().map(|body| &body["error"]["code"]),
        Ok(&serde_json::json!("network.mainnet_write_forbidden")),
        "a signed outer Allow rule opens no installed nonsigning mainnet action: {read_only:?}"
    );
    assert_eq!(
        run.control.methods().len() + run.oracle_control.methods().len(),
        reads,
        "the refused nonsigning action reads nothing"
    );
    run.f.server.verified_policy = loaded;
    let args = Tool::Pay.prepare_args(&run.f);
    let result = run
        .f
        .server
        .call_stellar_toolset_invoke(StellarToolsetInvokeArgs {
            toolset: TOOLSET.to_owned(),
            action: "stellar_rule_create_commit".to_owned(),
            chain_id: Some("stellar:mainnet".to_owned()),
            args: args.clone(),
        })
        .await;
    assert!(
        result.is_ok(),
        "a nonpayment signing action returns the entry refusal before resolving arguments: {result:?}"
    );
    let result = wire(&result.unwrap());
    assert_eq!(
        result["error"]["code"], "network.mainnet_write_forbidden",
        "{result}"
    );
    for action in [
        "stellar_pay ",
        "STELLAR_PAY",
        "stellar_pay_commit\u{1b}[0m",
        " stellar_pay_commit",
    ] {
        let result = run
            .f
            .server
            .call_stellar_toolset_invoke(StellarToolsetInvokeArgs {
                toolset: TOOLSET.to_owned(),
                action: action.to_owned(),
                chain_id: Some("stellar:mainnet".to_owned()),
                args: args.clone(),
            })
            .await;
        assert!(
            result.is_err() || result.as_ref().unwrap().is_error == Some(true),
            "raw alias {action:?} refuses"
        );
    }
    let wrong_chain = run
        .f
        .server
        .call_stellar_toolset_invoke(StellarToolsetInvokeArgs {
            toolset: TOOLSET.to_owned(),
            action: "stellar_pay_commit".to_owned(),
            chain_id: Some("stellar:testnet".to_owned()),
            args,
        })
        .await
        .unwrap_err();
    assert!(wrong_chain.message.starts_with("chain_id mismatch:"));
    assert!(run.pending().is_empty());
    assert!(!run.grants.exists());
    assert!(run.control.sent().is_empty());
}

const DESTINATIONS: [(&str, &str, &str); 3] = [
    (
        "GBPXXOA5N4JYPESHAADMQKBPWZWQDQ64ZV6ZL2S3LAGW4SY7NTCMWIVL",
        "8419e4131cc68b0c89dc835394a978dc8cf090e5118e60af862c515c5b787483",
        "GBPXX...MWIVL",
    ),
    (
        "MBPXXOA5N4JYPESHAADMQKBPWZWQDQ64ZV6ZL2S3LAGW4SY7NTCMWAAAAAAAAAAAACKJY",
        "64e93b350686c45c3c01d84623636a6f40323d247be272b220d98744292907b4",
        "MBPXX...ACKJY",
    ),
    (
        "MBPXXOA5N4JYPESHAADMQKBPWZWQDQ64ZV6ZL2S3LAGW4SY7NTCMX77777777777752TU",
        "ce738b37887ec1ae76a1c81c5140596d400dc64a883fccc4f13605822726b99b",
        "MBPXX...752TU",
    ),
];

fn recorded_amount(run: &Run, bucket: &str) -> (i128, usize) {
    let state = super::common::tests::mainnet::ledger(&run.f).unwrap();
    let records = state["entries"]
        .as_array()
        .unwrap()
        .iter()
        .find(|entry| entry["bucket"] == bucket)
        .unwrap()["records"]
        .as_array()
        .unwrap();
    (
        records
            .iter()
            .map(|record| record["amount"].as_str().unwrap().parse::<i128>().unwrap())
            .sum(),
        records.len(),
    )
}

#[tokio::test]
#[serial_test::serial(keyring)]
#[serial_test::serial(clock)]
#[serial_test::serial]
async fn public_composed_cap_debits_once_and_preserves_exact_headroom() {
    use stellar_agent_core::policy::v1::criteria::state_store::{
        StateKey, WindowEntry, WindowLimit,
    };
    let run = Run::with_policy(
        "allow",
        "allow",
        &["propose-transaction", "sign-payment"],
        |raw| {
            let mut doc = raw.parse::<toml_edit::DocumentMut>().unwrap();
            for rule in doc["rules"].as_array_of_tables_mut().unwrap().iter_mut() {
                if rule["match"]["tool"].as_str() == Some("stellar_toolset_invoke") {
                    for criterion in rule["criteria"].as_array_mut().unwrap().iter_mut() {
                        let criterion = criterion.as_inline_table_mut().unwrap();
                        if criterion["kind"].as_str() == Some("per_period_cap") {
                            criterion.insert("max_stroops", toml_edit::Value::from("100"));
                        }
                    }
                }
            }
            doc.to_string()
        },
    )
    .await;
    run.f
        .server
        .window_store
        .record_authorized(
            run.f.server.security_profile(),
            &[WindowEntry::new(
                StateKey::new("operator", 1, "native", 86_400),
                now_unix_ms().unwrap(),
                40,
                WindowLimit::Amount {
                    asset: "native".into(),
                    window: "1d".into(),
                    max_stroops: 200,
                },
            )],
        )
        .unwrap();
    assert_eq!(recorded_amount(&run, "native"), (40, 1));
    run.grant(DESTINATIONS[0].0);
    for (amount, admitted) in [(50, true), (11, false), (10, true)] {
        let mut args = Tool::Pay.prepare_args(&run.f);
        args["amount_in_stroops"] = amount.to_string().into();
        let prepared = run.invoke("stellar_pay", args.clone()).await;
        if !admitted {
            assert_eq!(
                prepared["error"]["code"], "policy.deny.per_period_cap_exceeded",
                "{prepared}"
            );
            assert_eq!(recorded_amount(&run, "native"), (90, 2));
            assert_eq!(run.control.sent().len(), 1);
            continue;
        }
        assert_eq!(prepared["ok"], true, "{prepared}");
        let result = run
            .invoke("stellar_pay_commit", run.commit_args(args, &prepared))
            .await;
        assert_eq!(result["ok"], true, "{result}");
        assert_eq!(
            recorded_amount(&run, "native"),
            if amount == 50 { (90, 2) } else { (100, 3) }
        );
        run.source_sequence(if amount == 50 { 2 } else { 3 });
    }
    assert_eq!(run.control.sent().len(), 2);
    assert_eq!(authorizations(&run.f).len(), 2);
    assert!(run.pending().is_empty());
}

#[tokio::test]
#[serial_test::serial(keyring)]
#[serial_test::serial(clock)]
#[serial_test::serial]
async fn public_outer_unlisted_classification_controls_threshold_and_holds() {
    use super::common::tests::mainnet::{ledger, observe};
    let threshold = stellar_agent_core::profile::schema::MINIMUM_FLOOR;
    for amount in [threshold - 1, threshold, threshold + 1] {
        let run = Run::with_policy(
            "allow",
            "allow",
            &["propose-transaction", "sign-payment"],
            |raw| {
                let raw = raw
                    .replace("max_stroops = \"100\"", "max_stroops = \"20000000000\"")
                    .replace("max_stroops = \"200\"", "max_stroops = \"40000000000\"");
                let mut doc = raw.parse::<toml_edit::DocumentMut>().unwrap();
                for rule in doc["rules"].as_array_of_tables_mut().unwrap().iter_mut() {
                    if rule["match"]["tool"].as_str() == Some("stellar_toolset_invoke") {
                        for criterion in rule["criteria"].as_array_mut().unwrap().iter_mut() {
                            let criterion = criterion.as_inline_table_mut().unwrap();
                            if criterion["kind"].as_str() == Some("counterparty_allowlist") {
                                criterion.insert(
                                    "allowlist",
                                    toml_edit::Value::Array(toml_edit::Array::new()),
                                );
                                let mut budget = toml_edit::InlineTable::new();
                                for (key, value) in
                                    [("mode", "budget"), ("asset", "native"), ("window", "1d")]
                                {
                                    budget.insert(key, value.into());
                                }
                                budget.insert("per_tx_stroops", 15_000_000_000_i64.into());
                                budget.insert("per_period_stroops", 30_000_000_000_i64.into());
                                criterion.insert("unlisted", budget.into());
                            }
                        }
                    }
                }
                doc.to_string()
            },
        )
        .await;
        let mut args = Tool::Pay.prepare_args(&run.f);
        args["amount_in_stroops"] = amount.to_string().into();
        args["memo_text"] = "invoice".into();
        let prepared = run.invoke("stellar_pay", args.clone()).await;
        assert_eq!(prepared["ok"], true, "{prepared}");
        assert!(run.pending().is_empty());
        let grant = run.grant(args["destination"].as_str().unwrap());
        let commit = run.commit_args(args, &prepared);
        let at_seed = Arc::new(std::sync::Mutex::new(Vec::<Value>::new()));
        let captured = Arc::clone(&at_seed);
        let path = run.f.server.window_store.path().to_path_buf();
        observe(&run.f.on_seed_read, move || {
            let bytes = std::fs::read(&path).unwrap();
            captured
                .lock()
                .unwrap()
                .push(serde_json::from_slice(&bytes[32..]).unwrap());
        });
        let result = run.invoke("stellar_pay_commit", commit).await;
        *run.f.on_seed_read.lock().unwrap() = None;
        assert_eq!(result["ok"], true, "{result}");
        if amount >= threshold {
            assert_eq!(
                result["data"]["cross_check"]["status"], "passed",
                "{result}"
            );
            assert!(run.oracle_control.count("getLedgerEntries") > 0);
        }
        let captures = at_seed.lock().unwrap();
        assert_eq!(captures.len(), 1);
        let holds = captures[0]["holds"].as_array().unwrap();
        let amount_text = amount.to_string();
        assert_eq!(
            holds.len(),
            3,
            "one native debit, one call, and the outer unlisted debit: {holds:?}"
        );
        assert_eq!(
            holds
                .iter()
                .filter(|hold| hold["bucket"] == "unlisted:native"
                    && hold["amount"].as_str() == Some(amount_text.as_str()))
                .count(),
            1,
            "the outer rule's own classification sizes its hold"
        );
        assert_eq!(recorded_amount(&run, "native"), (i128::from(amount), 1));
        assert_eq!(
            recorded_amount(&run, "unlisted:native"),
            (i128::from(amount), 1)
        );
        let records = authorizations(&run.f);
        assert_eq!(records.len(), 1);
        assert!(records[0]["expires_ms"].as_u64().unwrap() <= grant.expires_at_unix_ms);
        assert!(records[0]["policy_authority"].is_object());
        assert!(records[0]["approval_nonce"].is_null());
        assert!(
            ledger(&run.f).unwrap()["holds"]
                .as_array()
                .is_none_or(Vec::is_empty)
        );
        let audit =
            std::fs::read_to_string(&run.f.server.security_profile().audit_log_path).unwrap();
        let rows: Vec<Value> = audit
            .lines()
            .filter_map(|line| serde_json::from_str(line).ok())
            .filter(|row: &Value| row["kind"] == "value_action_pending")
            .collect();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0]["policy_decision"], "allow");
        assert_eq!(run.control.sent().len(), 1);
    }
}

#[tokio::test]
#[serial_test::serial(keyring)]
#[serial_test::serial(clock)]
#[serial_test::serial]
async fn exact_muxed_mainnet_grant_preserves_its_id() {
    for first in [false, true] {
        for (granted, wrong) in [
            (DESTINATIONS[1].0, DESTINATIONS[2].0),
            (DESTINATIONS[2].0, DESTINATIONS[1].0),
        ] {
            let run =
                Run::new_enforced("allow", "allow", &["propose-transaction", "sign-payment"]).await;
            let original = run.grant(granted);
            let mut args = Tool::Pay.prepare_args(&run.f);
            args["destination"] = wrong.into();
            let prepared = run.prepare_route(&args, first).await;
            assert_eq!(prepared["ok"], true, "{prepared}");
            let refused = run
                .f
                .server
                .call_stellar_toolset_invoke(StellarToolsetInvokeArgs {
                    toolset: TOOLSET.to_owned(),
                    action: "stellar_pay_commit".to_owned(),
                    chain_id: Some("stellar:mainnet".to_owned()),
                    args: run.commit_args(args, &prepared),
                })
                .await
                .unwrap();
            let (code, message, _) = assert_business_envelope(&refused);
            assert_eq!(code, "toolset.first_invoke_unavailable", "{message}");
            assert_eq!(message, FIRST_INVOKE_UNAVAILABLE_TEXT);
            assert!(run.pending().is_empty());
            assert!(run.control.sent().is_empty());
            assert!(authorizations(&run.f).is_empty());
            let mut args = Tool::Pay.prepare_args(&run.f);
            args["destination"] = granted.into();
            let prepared = run.prepare_route(&args, first).await;
            assert_eq!(prepared["ok"], true, "{prepared}");
            run.source_sequence(8);
            let result = run
                .invoke("stellar_pay_commit", run.commit_args(args, &prepared))
                .await;
            assert_eq!(result["ok"], true, "{result}");
            assert_eq!(result["data"]["destination"], granted);
            let decoded = stellar_agent_core::envelope_decode::decode_authoritative_args(
                &run.control.sent()[0],
                "stellar_pay_commit",
            )
            .unwrap();
            assert_eq!(decoded["sequence_number"], 9);
            assert_eq!(decoded["destination"], granted);
            assert_eq!(run.control.sent().len(), 1);
            assert!(
                authorizations(&run.f)[0]["expires_ms"].as_u64().unwrap()
                    <= original.expires_at_unix_ms
            );
        }
    }
}

/// Two commits that verified the same live approval at the same time have one
/// effect: of a stored intent with a nonce each, of a stored intent by nonce and
/// by business id, and of an envelope record with one nonce.
#[tokio::test]
#[serial_test::serial(keyring)]
#[serial_test::serial(clock)]
#[serial_test::serial]
async fn simultaneous_public_proofs_have_one_payment_effect() {
    for (envelope, by_id) in [(false, false), (false, true), (true, false)] {
        let mut run = Run::with_timeout(
            "require_approval",
            "require_approval",
            &["propose-transaction", "sign-payment"],
            |raw| raw,
            false,
            30,
        )
        .await;
        let (args, prepared) = if envelope {
            let (args, prepared) = retained_envelope_payment(&run, None).await;
            (args, [prepared.clone(), prepared])
        } else {
            let args = Tool::Pay.prepare_args(&run.f);
            let first = run.prepare_route(&args, true).await;
            let second = run.prepare_route(&args, false).await;
            assert_ne!(first["data"]["nonce"], second["data"]["nonce"]);
            (args, [first, second])
        };
        let [first, second] = &prepared;
        assert_eq!(first["ok"], true, "{first}");
        assert_eq!(second["ok"], true, "{second}");
        assert_eq!(
            first["data"]["envelope_xdr"],
            second["data"]["envelope_xdr"]
        );
        assert_eq!(
            first["data"]["approval"]["approval_nonce"],
            second["data"]["approval"]["approval_nonce"]
        );
        run.grant(args["destination"].as_str().unwrap());
        let entry = run
            .pending()
            .into_iter()
            .find(|entry| first["data"]["approval"]["approval_nonce"] == entry.approval_nonce)
            .unwrap();
        run.f.attest(&entry);
        let mut first_args = run.commit_args(args.clone(), first);
        let mut second_args = if by_id {
            args
        } else {
            run.commit_args(args, second)
        };
        for commit in [&mut first_args, &mut second_args] {
            commit["approval_nonce"] = entry.approval_nonce.clone().into();
        }
        let arrivals = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        run.f.server.payment_proof_barrier = Some((
            Arc::new(tokio::sync::Barrier::new(2)),
            Arc::clone(&arrivals),
        ));
        // Keep confirmation pending until the loser observes the open attempt.
        run.control
            .transaction_unknown
            .store(true, Ordering::SeqCst);
        let finished = tokio::sync::Notify::new();
        let (toolset, direct, ()) = tokio::join!(
            async {
                let result = run.invoke("stellar_pay_commit", first_args).await;
                finished.notify_one();
                result
            },
            async {
                let result = Tool::Pay.commit(&run.f.server, second_args).await;
                finished.notify_one();
                result
            },
            async {
                finished.notified().await;
                run.control
                    .transaction_unknown
                    .store(false, Ordering::SeqCst);
            }
        );
        run.f.server.payment_proof_barrier = None;
        let direct = wire(&direct.unwrap());
        assert_eq!(
            arrivals.load(Ordering::SeqCst),
            2,
            "both calls verified the same live proof before either could mint"
        );
        let results = [toolset, direct];
        assert_eq!(
            results.iter().filter(|result| result["ok"] == true).count(),
            1,
            "{results:?}"
        );
        let loser = results.iter().find(|result| result["ok"] == false).unwrap();
        let code = if envelope {
            "nonce.replayed"
        } else {
            "operation.attempt_open"
        };
        assert_eq!(loser["error"]["code"], code, "{loser}");
        assert_eq!(run.control.sent().len(), 1);
        assert_eq!(authorizations(&run.f).len(), 1);
        assert_eq!(recorded_amount(&run, "native"), (10, 1));
    }
}

#[tokio::test]
#[serial_test::serial(keyring)]
#[serial_test::serial(clock)]
#[serial_test::serial]
async fn public_outer_cap_uses_payment_value_at_both_boundaries() {
    for cap in [9, 10] {
        let run = Run::with_policy(
            "allow",
            "allow",
            &["propose-transaction", "sign-payment"],
            |raw| {
                let mut doc = raw.parse::<toml_edit::DocumentMut>().unwrap();
                for rule in doc["rules"].as_array_of_tables_mut().unwrap().iter_mut() {
                    if rule["match"]["tool"].as_str() == Some("stellar_toolset_invoke") {
                        for criterion in rule["criteria"].as_array_mut().unwrap().iter_mut() {
                            let criterion = criterion.as_inline_table_mut().unwrap();
                            if criterion["kind"].as_str() == Some("per_tx_cap") {
                                criterion
                                    .insert("max_stroops", toml_edit::Value::from(cap.to_string()));
                            }
                        }
                    }
                }
                doc.to_string()
            },
        )
        .await;
        let args = Tool::Pay.prepare_args(&run.f);
        let toolset_prepared = run.invoke("stellar_pay", args.clone()).await;
        if cap == 9 {
            assert_eq!(
                toolset_prepared["error"]["code"], "policy.deny.per_tx_cap_exceeded",
                "preparation must evaluate the payment value: {toolset_prepared}"
            );
            assert!(toolset_prepared["data"].is_null());
        } else {
            assert_eq!(toolset_prepared["ok"], true, "{toolset_prepared}");
        }
        let direct_prepared = wire(&Tool::Pay.prepare(&run.f.server, &args).await);
        assert_eq!(direct_prepared["ok"], true, "{direct_prepared}");
        run.grant(args["destination"].as_str().unwrap());
        let result = run
            .invoke(
                "stellar_pay_commit",
                run.commit_args(args, &direct_prepared),
            )
            .await;
        if cap == 9 {
            assert_eq!(
                result["error"]["code"], "policy.deny.per_tx_cap_exceeded",
                "commit must evaluate the payment value: {result}"
            );
            assert!(authorizations(&run.f).is_empty());
            assert_eq!(run.f.seed_reads.load(Ordering::SeqCst), 0);
            assert!(run.control.sent().is_empty());
        } else {
            assert_eq!(result["ok"], true, "{result}");
            assert_eq!(run.control.sent().len(), 1);
        }
        assert!(run.pending().is_empty());
    }
}

#[tokio::test]
#[serial_test::serial(keyring)]
#[serial_test::serial(clock)]
#[serial_test::serial]
async fn signed_policy_composition_reuses_consent_across_public_routes() {
    for (outer, routed, outer_ttl, routed_ttl, reason, ttl) in [
        ("allow", "require_approval", 120, 60, "routed consent", 60),
        ("require_approval", "allow", 45, 120, "outer consent", 45),
        (
            "require_approval",
            "require_approval",
            60,
            120,
            "routed consent",
            60,
        ),
        (
            "require_approval",
            "require_approval",
            120,
            60,
            "routed consent",
            60,
        ),
        (
            "require_approval",
            "require_approval",
            60,
            60,
            "routed consent",
            60,
        ),
    ] {
        let run = Run::with_policy(
            outer,
            routed,
            &["propose-transaction", "sign-payment"],
            |raw| {
                let mut doc = raw.parse::<toml_edit::DocumentMut>().unwrap();
                for rule in doc["rules"].as_array_of_tables_mut().unwrap().iter_mut() {
                    if rule["decision"].as_str() == Some("require_approval") {
                        rule["ttl_secs"] = toml_edit::value(
                            if rule["match"]["tool"].as_str() == Some("stellar_toolset_invoke") {
                                outer_ttl
                            } else {
                                routed_ttl
                            },
                        );
                    }
                }
                doc.to_string()
            },
        )
        .await;
        let now = now_unix_ms().unwrap();
        let _policy_clock =
            stellar_agent_core::policy::v1::criteria::state_store::set_query_time_for_test(now);
        let args = Tool::Pay.prepare_args(&run.f);
        let prepared = run.invoke("stellar_pay", args.clone()).await;
        assert_eq!(prepared["ok"], true, "{prepared}");
        let first = run.pending();
        assert_eq!(first.len(), 1);
        assert_eq!(first[0].reason.as_deref(), Some(reason));
        assert_eq!(
            first[0].expires_at_unix_ms - first[0].created_at_unix_ms,
            ttl * 1000
        );
        let repeated = run.invoke("stellar_pay", args.clone()).await;
        assert_eq!(repeated["data"]["approval"], prepared["data"]["approval"]);
        let direct = wire(&Tool::Pay.prepare(&run.f.server, &args).await);
        assert_eq!(direct["ok"], true, "{direct}");
        assert_eq!(
            direct["data"]["envelope_xdr"],
            prepared["data"]["envelope_xdr"]
        );
        if routed == "require_approval" {
            assert_eq!(
                direct["data"]["approval"]["approval_nonce"],
                first[0].approval_nonce
            );
        }
        let grant = run.grant(args["destination"].as_str().unwrap());
        let mut commit = run.commit_args(args, &direct);
        assert_eq!(
            run.invoke("stellar_pay_commit", commit.clone()).await["error"]["code"],
            "policy.approval_required"
        );
        let retained = run.pending();
        assert_eq!(retained.len(), 1);
        assert_eq!(retained[0].approval_nonce, first[0].approval_nonce);
        assert_eq!(retained[0].expires_at_unix_ms, first[0].expires_at_unix_ms);
        commit["approval_nonce"] = first[0].approval_nonce.clone().into();
        run.f.attest(&first[0]);
        let sent = run.invoke("stellar_pay_commit", commit.clone()).await;
        assert_eq!(sent["ok"], true, "{sent}");
        let records = authorizations(&run.f);
        assert_eq!(records.len(), 1);
        let log = std::fs::read_to_string(&run.f.server.security_profile().audit_log_path).unwrap();
        let rows: Vec<Value> = log
            .lines()
            .filter_map(|line| serde_json::from_str(line).ok())
            .filter(|row: &Value| row["kind"] == "value_action_pending")
            .collect();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0]["policy_decision"], "require_approval");
        let policy = run.f.server.verified_policy.as_deref().unwrap();
        assert_eq!(
            rows[0]["policy_digest"],
            stellar_agent_core::hex::encode(&policy.digest()),
            "the payment audit retains the governing signed policy"
        );
        assert_eq!(
            rows[0]["rule_index"],
            if routed == "allow" { 1 } else { 4 },
            "outer-only approval selects the outer rule; a tie selects the routed commit"
        );
        assert_eq!(rows[0]["approval_nonce"], first[0].approval_nonce);
        assert_eq!(rows[0]["legs"].as_array().unwrap().len(), 1);
        assert_eq!(rows[0]["legs"][0]["amount"], "10");
        assert_eq!(rows[0]["legs"][0]["asset"], "native");
        assert!(grant.expires_at_unix_ms > first[0].expires_at_unix_ms);
        assert_eq!(
            records[0]["expires_ms"],
            envelope_deadline(&run.control.sent()[0]) * 1000,
            "the clipped transaction deadline bounds authorization"
        );
        assert!(
            records[0]["approval_nonce"].is_string(),
            "consent authority: {}",
            records[0]
        );
        assert_eq!(run.control.sent().len(), 1);
        let replay = wire(&Tool::Pay.commit(&run.f.server, commit).await.unwrap());
        assert_eq!(replay["data"]["status"], "replayed", "{replay}");
        assert_eq!(replay["data"]["destination"], sent["data"]["destination"]);
        assert_eq!(run.control.sent().len(), 1);
    }
}

#[tokio::test]
#[serial_test::serial(keyring)]
#[serial_test::serial(clock)]
#[serial_test::serial]
async fn granted_mainnet_payment_preserves_six_complete_destinations() {
    for (outer, routed) in [
        ("allow", "allow"),
        ("require_approval", "allow"),
        ("allow", "require_approval"),
        ("deny", "allow"),
        ("allow", "deny"),
    ] {
        granted_mainnet_destination_matrix(outer, routed).await;
    }
}

async fn granted_mainnet_destination_matrix(outer: &str, routed: &str) {
    use stellar_agent_core::envelope_decode::{
        ClassicOperation, ClassicTransactionKind, classic_summary,
    };
    use stellar_agent_core::profile::receipt::{PaymentDestinations, ReceiptStore};
    for issued in [false, true] {
        for (destination, hash, redaction) in DESTINATIONS {
            let issuer = stellar_agent_test_support::signed_envelope::account_id_for_seed([7; 32]);
            let asset = if issued {
                format!("USD:{issuer}")
            } else {
                "native".to_owned()
            };
            let run = Run::with_policy(
                outer,
                routed,
                &["propose-transaction", "sign-payment"],
                |raw| {
                    if !issued {
                        return raw;
                    }
                    let mut doc = raw
                        .replace("\"native\"", &format!("\"{asset}\""))
                        .parse::<toml_edit::DocumentMut>()
                        .unwrap();
                    doc["mainnet"]["cross_check_thresholds"][&asset] = toml_edit::value("100");
                    doc.to_string()
                },
            )
            .await;
            if issued {
                run.issued_entries("USD", &issuer);
            }
            let grant = run.grant_asset(DESTINATIONS[0].0, if issued { &asset } else { "XLM" });
            let grant_bytes = std::fs::read(&run.grants).unwrap();
            let mut args = Tool::Pay.prepare_args(&run.f);
            args["destination"] = destination.into();
            args["asset"] = asset.clone().into();
            let prepared = run.invoke("stellar_pay", args.clone()).await;
            if outer == "deny" || routed == "deny" {
                assert_eq!(prepared["error"]["code"], "policy.deny.explicit_rule_deny");
                if routed == "allow" {
                    let direct = wire(&Tool::Pay.prepare(&run.f.server, &args).await);
                    assert_eq!(direct["ok"], true, "{direct}");
                    let denied = run
                        .invoke("stellar_pay_commit", run.commit_args(args, &direct))
                        .await;
                    assert_eq!(denied["error"]["code"], "policy.deny.explicit_rule_deny");
                }
                assert!(run.pending().is_empty());
                assert!(run.control.sent().is_empty());
                assert!(authorizations(&run.f).is_empty());
                assert_eq!(run.f.seed_reads.load(Ordering::SeqCst), 0);
                assert_eq!(std::fs::read(&run.grants).unwrap(), grant_bytes);
                continue;
            }
            assert_eq!(prepared["ok"], true, "{asset}/{destination}: {prepared}");
            let requires = outer == "require_approval" || routed == "require_approval";
            assert_eq!(prepared["data"]["approval"].is_null(), !requires);
            let mut commit = run.commit_args(args, &prepared);
            if requires {
                let pending = run.pending();
                assert_eq!(pending.len(), 1);
                let refused = run.invoke("stellar_pay_commit", commit.clone()).await;
                assert_eq!(refused["error"]["code"], "policy.approval_required");
                assert_eq!(run.pending()[0].approval_nonce, pending[0].approval_nonce);
                assert!(run.control.sent().is_empty());
                assert!(authorizations(&run.f).is_empty());
                assert_eq!(run.f.seed_reads.load(Ordering::SeqCst), 0);
                commit["approval_nonce"] = pending[0].approval_nonce.clone().into();
                run.f.attest(&pending[0]);
            }
            let result = run
                .f
                .server
                .call_stellar_toolset_invoke(StellarToolsetInvokeArgs {
                    toolset: TOOLSET.to_owned(),
                    action: "stellar_pay_commit".to_owned(),
                    chain_id: Some("stellar:mainnet".to_owned()),
                    args: commit,
                })
                .await;
            assert!(result.is_ok(), "a G grant covers {destination}: {result:?}");
            let result = wire(&result.unwrap());
            assert_eq!(result["ok"], true, "{asset}/{destination}: {result}");
            assert_eq!(result["data"]["destination"], destination);
            let pending = run.pending();
            assert_eq!(pending.len(), usize::from(requires));
            assert!(
                pending
                    .iter()
                    .all(|entry| !super::common::tests::mainnet::is_consumed(entry)),
                "{asset}/{destination}: a live canonical operation retains its inbox entry"
            );
            if let Some(entry) = pending.first() {
                let record = stellar_agent_network::policy_state::ApprovalStatus::new(
                    &run.f.server.window_store,
                    run.f.server.security_profile(),
                )
                .find_by_nonce(&entry.approval_nonce)
                .unwrap()
                .expect("durable approval record")
                .record;
                assert_eq!(
                    record.state,
                    stellar_agent_network::policy_state::ApprovalState::Consumed,
                    "{asset}/{destination}: durable approval is consumed"
                );
            }
            let sent = run.control.sent();
            assert_eq!(sent.len(), 1);
            assert_eq!(
                classic_summary(&sent[0], ClassicTransactionKind::Payment)
                    .unwrap()
                    .operation,
                ClassicOperation::Payment {
                    destination: destination.to_owned(),
                    asset: if issued {
                        asset.clone()
                    } else {
                        "XLM".to_owned()
                    },
                    amount_stroops: 10
                }
            );
            let authorizations = authorizations(&run.f);
            assert_eq!(authorizations.len(), 1);
            assert_eq!(
                authorizations[0]["state"], "used",
                "{asset}/{destination}: durable authorization is consumed: {}",
                authorizations[0]
            );
            assert_eq!(
                authorizations[0]["disposition"], "used",
                "{asset}/{destination}: durable authorization disposition is used: {}",
                authorizations[0]
            );
            assert!(authorizations[0]["expires_ms"].as_u64().unwrap() <= grant.expires_at_unix_ms);
            assert_eq!(
                std::fs::read(&run.grants).unwrap(),
                grant_bytes,
                "the original grant identity and interval stay unchanged"
            );
            let log =
                std::fs::read_to_string(&run.f.server.security_profile().audit_log_path).unwrap();
            let rows: Vec<Value> = log
                .lines()
                .filter_map(|line| serde_json::from_str(line).ok())
                .filter(|row: &Value| row["kind"] == "value_action_pending")
                .collect();
            assert_eq!(rows.len(), 1, "{log}");
            assert_eq!(
                rows[0]["policy_decision"],
                if requires {
                    "require_approval"
                } else {
                    "allow"
                }
            );
            let leg = &rows[0]["legs"][0];
            assert_eq!(leg["destination_sha256"], hash);
            assert_eq!(leg["destination_redacted"], redaction);
            assert_eq!(leg["amount"], "10");
            assert_eq!(leg["asset"], asset);
            assert!(!log.contains(destination));
            let receipts = ReceiptStore::open("operator").unwrap().all().unwrap();
            assert_eq!(receipts.len(), 1);
            let expected = if destination.starts_with('M') {
                PaymentDestinations::Single(destination.to_owned())
            } else {
                PaymentDestinations::None
            };
            assert_eq!(receipts[0].destinations, expected);
        }
    }
}

#[tokio::test]
#[serial_test::serial(keyring)]
#[serial_test::serial(clock)]
#[serial_test::serial]
async fn public_payment_recovery_refuses_malformed_store_and_isolates_broken_links() {
    for case in ["duplicate", "missing", "unknown", "broken link"] {
        let run = Run::new(
            "require_approval",
            "allow",
            &["propose-transaction", "sign-payment"],
        )
        .await;
        let args = Tool::Pay.prepare_args(&run.f);
        let prepared = run.invoke("stellar_pay", args.clone()).await;
        assert_eq!(prepared["ok"], true);
        let path = run
            .f
            .server
            .resolve_approval_dir()
            .unwrap()
            .join("operator.toml");
        let original = std::fs::read_to_string(&path).unwrap();
        let mut file: toml_edit::DocumentMut = original.parse().unwrap();
        match case {
            "duplicate" => {}
            "missing" => {
                file["payment_recovery"][0]
                    .as_table_mut()
                    .unwrap()
                    .remove("expires");
            }
            "unknown" => {
                file["payment_recovery"][0]["unrecognized"] = toml_edit::value(true);
            }
            "broken link" => {
                let created = file["payment_recovery"][0]["created"].as_integer().unwrap();
                file["payment_recovery"][0]["created"] = toml_edit::value(created + 1);
            }
            _ => unreachable!(),
        }
        let bytes = if case == "duplicate" {
            let start = original.find("[[payment_recovery]]").unwrap();
            format!("{original}\n{}", &original[start..])
        } else {
            file.to_string()
        };
        let _: toml_edit::DocumentMut = bytes.parse().unwrap();
        std::fs::write(&path, &bytes).unwrap();
        let result = run
            .f
            .server
            .call_stellar_toolset_invoke(StellarToolsetInvokeArgs {
                toolset: TOOLSET.into(),
                action: "stellar_pay".into(),
                chain_id: Some("stellar:mainnet".into()),
                args: args.clone(),
            })
            .await;
        if case == "broken link" {
            let body = wire(&result.unwrap());
            assert_eq!(
                body["error"]["code"], "approval.entry_inconsistent",
                "the broken link refuses only its use"
            );
            let mut store = PendingApprovalStore::open(path.clone()).unwrap();
            assert_eq!(
                store.snapshot(now_unix_ms().unwrap()).len(),
                1,
                "the malformed-use record remains listable"
            );
            let nonce = prepared["data"]["approval"]["approval_nonce"]
                .as_str()
                .unwrap();
            store
                .reject(nonce, now_unix_ms().unwrap(), 300_000)
                .unwrap();
            drop(store);
            let mut independent = args;
            independent["business_id"] = uuid::Uuid::new_v4().to_string().into();
            independent["memo_id"] = 7.into();
            let next = run.invoke("stellar_pay", independent.clone()).await;
            assert_eq!(
                next["ok"], true,
                "an unrelated payment still prepares: {next}"
            );
            let entry = run
                .pending()
                .into_iter()
                .find(|entry| {
                    entry.approval_nonce
                        == next["data"]["approval"]["approval_nonce"].as_str().unwrap()
                })
                .unwrap();
            run.grant(independent["destination"].as_str().unwrap());
            let mut commit = run.commit_args(independent, &next);
            commit["approval_nonce"] = entry.approval_nonce.clone().into();
            run.f.attest(&entry);
            assert_eq!(
                run.invoke("stellar_pay_commit", commit).await["ok"],
                true,
                "an unrelated payment still submits"
            );
            assert_eq!(run.control.sent().len(), 1);
        } else {
            // The initial inbox open refuses the whole file on the protocol
            // error channel.
            let error = result.expect_err(
                "a malformed recovery section must refuse the public preparation typed",
            );
            assert_eq!(
                (error.code, &*error.message, error.data),
                (
                    rmcp::model::ErrorCode::INTERNAL_ERROR,
                    "approval.store_error: approval I/O error: Other",
                    None
                ),
                "{case}"
            );
            assert_eq!(
                std::fs::read_to_string(&path).unwrap(),
                bytes,
                "a malformed file is never rewritten"
            );
            assert!(authorizations(&run.f).is_empty());
            assert!(run.control.sent().is_empty());
        }
    }
}

#[tokio::test]
#[serial_test::serial(keyring)]
#[serial_test::serial(clock)]
#[serial_test::serial]
async fn public_payment_reuses_consent_at_approval_capacity() {
    let run = Run::new("require_approval", "allow", &["propose-transaction"]).await;
    let args = Tool::Pay.prepare_args(&run.f);
    let prepared = run.invoke("stellar_pay", args.clone()).await;
    assert_eq!(prepared["ok"], true);
    let path = run
        .f
        .server
        .resolve_approval_dir()
        .unwrap()
        .join("operator.toml");
    let mut file: toml_edit::DocumentMut = std::fs::read_to_string(&path).unwrap().parse().unwrap();
    let template = file["pending"][0].as_table().unwrap().clone();
    let entries = file["pending"].as_array_of_tables_mut().unwrap();
    while entries.len() < 4096 {
        let mut entry = template.clone();
        entry["approval_nonce"] = toml_edit::value(format!("capacity{:014}", entries.len()));
        entries.push(entry);
    }
    let bytes = file.to_string();
    std::fs::write(&path, &bytes).unwrap();
    assert_eq!(
        PendingApprovalStore::open(path.clone()).unwrap().len(),
        4096
    );
    let result = run
        .f
        .server
        .call_stellar_toolset_invoke(StellarToolsetInvokeArgs {
            toolset: TOOLSET.into(),
            action: "stellar_pay".into(),
            chain_id: Some("stellar:mainnet".into()),
            args,
        })
        .await;
    assert!(
        result.is_ok(),
        "an existing recovery key is reused before checking capacity: {result:?}"
    );
    assert_eq!(
        wire(&result.unwrap())["data"]["approval"],
        prepared["data"]["approval"]
    );
    assert_eq!(std::fs::read_to_string(&path).unwrap(), bytes);

    // A new key at genuine capacity: every entry is live, so nothing is
    // collected and the payment refuses typed without a write.
    let mut new_key = Tool::Pay.prepare_args(&run.f);
    new_key["amount_in_stroops"] = "9".into();
    let refused = run
        .f
        .server
        .call_stellar_toolset_invoke(StellarToolsetInvokeArgs {
            toolset: TOOLSET.into(),
            action: "stellar_pay".into(),
            chain_id: Some("stellar:mainnet".into()),
            args: new_key,
        })
        .await
        .map(|result| wire(&result))
        .map_err(|error| error.message.to_string());
    assert_eq!(
        refused,
        Err(
            "approval.store_error: pending approval store full: maximum 4096 entries reached; \
             retained payment bindings occupy capacity until their retention ends, and \
             `stellar-agent approve gc --profile operator` frees them afterward"
                .to_owned()
        ),
        "a new key at genuine capacity refuses with the store's capacity error"
    );
    assert_eq!(std::fs::read_to_string(&path).unwrap(), bytes);
    assert_eq!(PendingApprovalStore::open(path).unwrap().len(), 4096);
    assert!(authorizations(&run.f).is_empty());
    assert!(run.control.sent().is_empty());
}

#[tokio::test]
#[serial_test::serial(keyring)]
#[serial_test::serial(clock)]
#[serial_test::serial]
async fn public_muxed_business_conflict_keeps_the_original_payment() {
    let run = Run::new_enforced("allow", "allow", &["propose-transaction", "sign-payment"]).await;
    let mut args = Tool::Pay.prepare_args(&run.f);
    args["destination"] = DESTINATIONS[1].0.into();
    run.grant(DESTINATIONS[0].0);
    let prepared = run.invoke("stellar_pay", args.clone()).await;
    assert_eq!(prepared["ok"], true);
    let mut conflicting = args.clone();
    conflicting["destination"] = DESTINATIONS[2].0.into();
    for sent in [false, true] {
        let direct = wire(&Tool::Pay.prepare(&run.f.server, &conflicting).await);
        assert_eq!(
            direct["error"]["code"], "operation.business_id_conflict",
            "a different full M ID cannot replace the retained intent"
        );
        assert_eq!(run.control.sent().len(), usize::from(sent));
        if !sent {
            let retry = run.invoke("stellar_pay", args.clone()).await;
            assert_eq!(
                retry["data"]["envelope_xdr"],
                prepared["data"]["envelope_xdr"]
            );
            let result = run
                .invoke("stellar_pay_commit", run.commit_args(args.clone(), &retry))
                .await;
            assert_eq!(result["ok"], true, "{result}");
            assert_eq!(result["data"]["destination"], DESTINATIONS[1].0);
        }
    }
    let replay = run
        .invoke("stellar_pay_commit", run.commit_args(args, &prepared))
        .await;
    assert_eq!(replay["ok"], true);
    assert_eq!(replay["data"]["destination"], DESTINATIONS[1].0);
    assert_eq!(run.control.sent().len(), 1);
    assert_eq!(authorizations(&run.f).len(), 1);
}

#[tokio::test]
#[serial_test::serial(keyring)]
#[serial_test::serial(clock)]
#[serial_test::serial]
async fn public_classic_payments_share_contract_named_accounting_in_both_route_orders() {
    use stellar_agent_core::policy::v1::criteria::state_store::{
        StateKey, WindowEntry, WindowLimit,
    };
    for issued in [false, true] {
        for first_toolset in [true, false] {
            let issuer = stellar_agent_test_support::signed_envelope::account_id_for_seed([7; 32]);
            let classic = if issued {
                format!("USD:{issuer}")
            } else {
                "native".to_owned()
            };
            let contract =
                stellar_agent_core::asset_id::CanonicalAsset::parse_payment_asset(&classic)
                    .unwrap()
                    .sac_contract_id(stellar_agent_core::profile::caip2::MAINNET_PASSPHRASE)
                    .unwrap();
            let run = Run::with_policy(
                "allow",
                "allow",
                &["propose-transaction", "sign-payment"],
                |raw| {
                    let mut doc = raw
                        .replace("\"native\"", &format!("\"{contract}\""))
                        .parse::<toml_edit::DocumentMut>()
                        .unwrap();
                    if issued {
                        doc["mainnet"]["cross_check_thresholds"][&contract] =
                            toml_edit::value("100");
                    }
                    for rule in doc["rules"].as_array_of_tables_mut().unwrap().iter_mut() {
                        for criterion in rule["criteria"].as_array_mut().unwrap().iter_mut() {
                            let criterion = criterion.as_inline_table_mut().unwrap();
                            if criterion["kind"].as_str() == Some("per_period_cap") {
                                criterion.insert("max_stroops", "100".into());
                            }
                        }
                    }
                    doc.to_string()
                },
            )
            .await;
            if issued {
                run.issued_entries("USD", &issuer);
            }
            run.f
                .server
                .window_store
                .record_authorized(
                    run.f.server.security_profile(),
                    &[WindowEntry::new(
                        StateKey::new("operator", 1, &contract, 86_400),
                        now_unix_ms().unwrap(),
                        40,
                        WindowLimit::Amount {
                            asset: contract.clone(),
                            window: "1d".to_owned(),
                            max_stroops: 100,
                        },
                    )],
                )
                .unwrap();
            assert_eq!(recorded_amount(&run, &contract), (40, 1));
            run.grant_asset(DESTINATIONS[0].0, if issued { &classic } else { "XLM" });
            for (amount, admitted) in [(50, true), (11, false), (10, true)] {
                let toolset = if amount == 50 {
                    first_toolset
                } else {
                    !first_toolset
                };
                let mut args = Tool::Pay.prepare_args(&run.f);
                args["asset"] = if !issued && toolset {
                    "XLM".into()
                } else {
                    classic.clone().into()
                };
                args["amount_in_stroops"] = amount.to_string().into();
                let prepared = if toolset {
                    run.invoke("stellar_pay", args.clone()).await
                } else {
                    wire(&Tool::Pay.prepare(&run.f.server, &args).await)
                };
                if !admitted {
                    assert_eq!(
                        prepared["error"]["code"],
                        "policy.deny.per_period_cap_exceeded"
                    );
                    assert_eq!(recorded_amount(&run, &contract), (90, 2));
                    assert_eq!(run.control.sent().len(), 1);
                    continue;
                }
                assert_eq!(
                    prepared["ok"], true,
                    "an equivalent contract policy admits the classic payment: {prepared}"
                );
                let commit = run.commit_args(args, &prepared);
                let result = if toolset {
                    run.invoke("stellar_pay_commit", commit).await
                } else {
                    wire(&Tool::Pay.commit(&run.f.server, commit).await.unwrap())
                };
                assert_eq!(result["ok"], true, "{result}");
                assert_eq!(
                    recorded_amount(&run, &contract),
                    if amount == 50 { (90, 2) } else { (100, 3) },
                    "both spellings and routes use the same policy counter"
                );
                run.source_sequence(if amount == 50 { 2 } else { 3 });
            }
            assert_eq!(run.control.sent().len(), 2);
            assert_eq!(authorizations(&run.f).len(), 2);
            assert!(run.pending().is_empty());
        }
    }
}

#[tokio::test]
#[serial_test::serial(keyring)]
#[serial_test::serial(clock)]
#[serial_test::serial]
async fn public_outer_reserve_uses_authoritative_fee_for_native_and_issued() {
    use stellar_agent_test_support::xdr_fixtures::{
        account_entry_xdr_with_seq, account_ledger_key_xdr,
    };
    for issued in [false, true] {
        for allowed in [false, true] {
            let issuer = stellar_agent_test_support::signed_envelope::account_id_for_seed([7; 32]);
            let asset = if issued {
                format!("USD:{issuer}")
            } else {
                "native".to_owned()
            };
            let run = Run::with_policy(
                "allow",
                "allow",
                &["propose-transaction", "sign-payment"],
                |raw| {
                    let mut doc = raw
                        .replace("\"native\"", &format!("\"{asset}\""))
                        .parse::<toml_edit::DocumentMut>()
                        .unwrap();
                    if issued {
                        doc["mainnet"]["cross_check_thresholds"][&asset] = toml_edit::value("100");
                    }
                    for rule in doc["rules"].as_array_of_tables_mut().unwrap().iter_mut() {
                        if rule["match"]["tool"].as_str() == Some("stellar_toolset_invoke") {
                            let mut reserve = toml_edit::InlineTable::new();
                            reserve.insert("kind", "minimum_reserve".into());
                            reserve.insert("margin_stroops", 1_000_i64.into());
                            rule["criteria"].as_array_mut().unwrap().push(reserve);
                        }
                    }
                    doc.to_string()
                },
            )
            .await;
            if issued {
                run.issued_entries("USD", &issuer);
            }
            let mut entries = run
                .control
                .entries
                .lock()
                .unwrap()
                .clone()
                .unwrap_or_else(|| super::common::tests::mainnet::fixture_entries(&run.f));
            let source = run.f.envelope.source();
            let source_key = account_ledger_key_xdr(source);
            let native_debit = if issued { 0 } else { 10 };
            let subentries = u32::from(issued);
            let minimum_balance = (2 + i64::from(subentries)) * 5_000_000;
            let balance = minimum_balance + 1_000 + native_debit + 177 - i64::from(!allowed);
            for entry in &mut entries {
                if entry["key"] == source_key {
                    entry["xdr"] =
                        account_entry_xdr_with_seq(source, balance, subentries, 1).into();
                }
            }
            *run.control.entries.lock().unwrap() = Some(entries.clone());
            *run.oracle_control.entries.lock().unwrap() = Some(entries);
            let mut args = Tool::Pay.prepare_args(&run.f);
            args["asset"] = asset.clone().into();
            args["fee"] = "177".into();
            args["memo_text"] = "fee-sensitive".into();
            let prepared = run.invoke("stellar_pay", args.clone()).await;
            if allowed {
                assert_eq!(
                    prepared["ok"], true,
                    "the exact reserve boundary admits: {prepared}"
                );
            } else {
                assert_eq!(
                    prepared["error"]["code"], "policy.deny.minimum_reserve_breached",
                    "preparation includes the decoded native fee for {asset}: {prepared}"
                );
                assert!(prepared["data"].is_null());
            }
            assert!(run.pending().is_empty());
            assert!(run.control.sent().is_empty());
            assert!(authorizations(&run.f).is_empty());
            assert_eq!(run.f.seed_reads.load(Ordering::SeqCst), 0);
            let direct = wire(&Tool::Pay.prepare(&run.f.server, &args).await);
            assert_eq!(
                direct["ok"], true,
                "the routed policy permits the control: {direct}"
            );
            let facts = stellar_agent_core::envelope_decode::decode_authoritative_args(
                direct["data"]["envelope_xdr"].as_str().unwrap(),
                "stellar_pay_commit",
            )
            .unwrap();
            assert_eq!(facts["total_fee_stroops"], 177);
            assert_eq!(facts["sequence_number"], 2);
            run.grant_asset(DESTINATIONS[0].0, if issued { &asset } else { "XLM" });
            let nonce_reads = run.f.nonce_reads.load(Ordering::SeqCst);
            let committed = run
                .invoke("stellar_pay_commit", run.commit_args(args, &direct))
                .await;
            if allowed {
                assert_eq!(committed["ok"], true, "{committed}");
                assert_eq!(run.control.sent().len(), 1);
                assert_eq!(authorizations(&run.f).len(), 1);
            } else {
                assert_eq!(
                    committed["error"]["code"], "policy.deny.minimum_reserve_breached",
                    "commit includes the decoded native fee for {asset}: {committed}"
                );
                assert_eq!(
                    run.f.nonce_reads.load(Ordering::SeqCst),
                    nonce_reads,
                    "the outer reserve refuses before nonce HMAC"
                );
                assert!(run.f.server.replay_window.lock().await.is_empty());
                assert!(run.control.sent().is_empty());
                assert!(authorizations(&run.f).is_empty());
                assert_eq!(run.f.seed_reads.load(Ordering::SeqCst), 0);
            }
            assert!(run.pending().is_empty());
        }
    }
}

#[tokio::test]
#[serial_test::serial(keyring)]
#[serial_test::serial(clock)]
#[serial_test::serial]
async fn public_toolset_pairs_share_one_frame_and_leave_direct_calls_independent() {
    async fn account_reads(rpc: &wiremock::MockServer, account: &str) -> usize {
        let key = stellar_agent_test_support::xdr_fixtures::account_ledger_key_xdr(account);
        rpc.received_requests()
            .await
            .unwrap()
            .iter()
            .filter(|request| {
                let body: Value = serde_json::from_slice(&request.body).unwrap();
                body["method"] == "getLedgerEntries"
                    && body["params"]["keys"]
                        .as_array()
                        .is_some_and(|keys| keys.iter().any(|candidate| candidate == &key))
            })
            .count()
    }
    let mut run =
        Run::new_enforced("allow", "allow", &["propose-transaction", "sign-payment"]).await;
    let cache = Arc::new(super::common::tests::ChangingCounterpartyResolver(
        std::sync::atomic::AtomicUsize::new(0),
    ));
    run.f.server.counterparty_resolver = cache.clone();
    let args = Tool::Pay.prepare_args(&run.f);
    let prepared = run.invoke("stellar_pay", args.clone()).await;
    assert_eq!(prepared["ok"], true, "{prepared}");
    assert_eq!(cache.0.load(Ordering::SeqCst), 1, "one preparation frame");
    assert_eq!(
        account_reads(&run._primary, run.f.envelope.source()).await,
        1
    );
    assert_eq!(account_reads(&run._primary, DESTINATIONS[0].0).await, 1);
    let facts = stellar_agent_core::envelope_decode::decode_authoritative_args(
        prepared["data"]["envelope_xdr"].as_str().unwrap(),
        "stellar_pay_commit",
    )
    .unwrap();
    assert_eq!(
        facts,
        serde_json::json!({
            "source": run.f.envelope.source(), "destination": DESTINATIONS[0].0,
            "amount_stroops": "10", "asset": "XLM", "total_fee_stroops": 100,
            "sequence_number": 2, "memo_kind": "none", "memo": null,
        })
    );
    run.grant(DESTINATIONS[0].0);
    let result = run
        .invoke("stellar_pay_commit", run.commit_args(args, &prepared))
        .await;
    assert_eq!(result["ok"], true, "{result}");
    assert_eq!(
        cache.0.load(Ordering::SeqCst),
        2,
        "one frame per handler pair"
    );
    assert_eq!(
        account_reads(&run._primary, run.f.envelope.source()).await,
        4
    );
    assert_eq!(account_reads(&run._primary, DESTINATIONS[0].0).await, 2);
    assert_eq!(run.control.sent().len(), 1);
    assert_eq!(recorded_amount(&run, "native"), (10, 1));
    run.source_sequence(2);
    let direct = wire(
        &Tool::Pay
            .prepare(&run.f.server, &Tool::Pay.prepare_args(&run.f))
            .await,
    );
    assert_eq!(
        direct["ok"], true,
        "the next direct call has its own frame: {direct}"
    );
    assert_eq!(cache.0.load(Ordering::SeqCst), 3);
    assert_eq!(
        account_reads(&run._primary, run.f.envelope.source()).await,
        5
    );
    assert_eq!(account_reads(&run._primary, DESTINATIONS[0].0).await, 3);
    assert!(run.pending().is_empty());
    assert_eq!(run.control.sent().len(), 1);
}

#[tokio::test]
#[serial_test::serial(keyring)]
#[serial_test::serial(clock)]
#[serial_test::serial]
async fn public_toolset_commit_refreshes_reset_history_and_protects_open_operations() {
    use stellar_agent_core::policy::v1::criteria::state_store::{
        StateKey, WindowEntry, WindowLimit,
    };
    use stellar_agent_network::policy_state::{
        OwnerResetSignature, ResetConsent, ResetError, WindowStoreError,
    };
    let mut run = Run::new(
        "require_approval",
        "allow",
        &["propose-transaction", "sign-payment"],
    )
    .await;
    let barrier = Arc::new(tokio::sync::Barrier::new(2));
    let arrivals = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    run.f.server.payment_proof_barrier = Some((barrier.clone(), arrivals.clone()));
    let server = &run.f.server;
    let profile = server.security_profile();
    let now = now_unix_ms().unwrap();
    let key = StateKey::new("operator", 1, "rate_limit", 86_400);
    let history = WindowEntry::new(
        key.clone(),
        now,
        1,
        WindowLimit::Count {
            window: "1d".to_owned(),
            max_calls: 10,
        },
    );
    let shared = server.policy_engine.window_state_store().unwrap();
    server
        .window_store
        .record_and_persist(profile, &vec![history.clone(); 10])
        .unwrap();
    server
        .window_store
        .load_into_at("operator", profile, shared, now)
        .unwrap();
    assert_eq!(shared.query_window(&key, now).unwrap(), (10, 10));
    let writer = server.window_store.clone();
    let reset = |request_id| {
        writer.reset(
            profile,
            "operator",
            now,
            "reset window history",
            request_id,
            |row| {
                let owner = ed25519_dalek::SigningKey::from_bytes(&[11; 32]);
                Ok::<_, ()>(ResetConsent {
                    owner_signature: Some(OwnerResetSignature {
                        owner: owner.verifying_key().to_bytes(),
                        signature: stellar_agent_core::policy::v1::signature::sign(
                            &row.statement_digest(),
                            &owner,
                        ),
                    }),
                })
            },
            |_, _| Ok(()),
        )
    };
    reset("before-public-gate").unwrap();
    assert_eq!(shared.query_window(&key, now).unwrap(), (10, 10));
    let args = Tool::Pay.prepare_args(&run.f);
    let prepared = run.invoke("stellar_pay", args.clone()).await;
    assert_eq!(prepared["ok"], true, "{prepared}");
    run.grant(DESTINATIONS[0].0);
    let entry = run.pending().pop().unwrap();
    let mut commit = run.commit_args(args, &prepared);
    commit["approval_nonce"] = entry.approval_nonce.clone().into();
    run.f.attest(&entry);
    let reset_after_gate = async {
        while arrivals.load(Ordering::SeqCst) == 0 {
            tokio::task::yield_now().await;
        }
        let before = std::fs::read(writer.path()).unwrap();
        let refused = reset("after-public-gate");
        assert!(
            matches!(
                refused,
                Err(ResetError::Store {
                    error: WindowStoreError::OperationsOpen { open: 1 },
                    ..
                })
            ),
            "reset protects the live public operation: {refused:?}"
        );
        assert_eq!(std::fs::read(writer.path()).unwrap(), before);
        barrier.wait().await;
    };
    let payment = run.invoke("stellar_pay_commit", commit);
    tokio::pin!(payment);
    let result = tokio::select! {
        result = &mut payment => result,
        () = reset_after_gate => payment.await,
    };
    assert_eq!(
        result["ok"], true,
        "the public commit evaluates durable history, not the stale engine store: {result}"
    );
    assert_eq!(arrivals.load(Ordering::SeqCst), 1);
    assert_eq!(run.control.sent().len(), 1);
    assert_eq!(authorizations(&run.f).len(), 1);
    assert_eq!(recorded_amount(&run, "native"), (10, 1));
    assert_eq!(recorded_amount(&run, "rate_limit"), (1, 1));
    run.source_sequence(2);
    let mut direct_args = Tool::Pay.prepare_args(&run.f);
    direct_args["memo_text"] = "direct-after-reset".into();
    let direct = wire(&Tool::Pay.prepare(&run.f.server, &direct_args).await);
    assert_eq!(direct["ok"], true, "{direct}");
    let sent = wire(
        &Tool::Pay
            .commit(&run.f.server, run.commit_args(direct_args, &direct))
            .await
            .unwrap(),
    );
    assert_eq!(
        sent["ok"], true,
        "a direct payment after reset sees refreshed history: {sent}"
    );
    assert_eq!(run.control.sent().len(), 2);
    assert_eq!(recorded_amount(&run, "native"), (20, 2));
    assert_eq!(recorded_amount(&run, "rate_limit"), (2, 2));
}

#[tokio::test]
#[serial_test::serial(keyring)]
#[serial_test::serial(clock)]
#[serial_test::serial]
async fn public_mainnet_terminal_consent_survives_restart_and_clock_rollback() {
    use stellar_agent_core::policy::v1::criteria::state_store::set_query_time_for_test;
    for first_toolset in [true, false] {
        for (mode, code) in [
            ("expired", None),
            ("rejected", Some("policy.approval_rejected")),
            ("consumed", Some("policy.approval_consumed")),
        ] {
            // The operation's waiting window ends with its consent, so at
            // that end the retained operation answers with its stored state.
            let refuses = |body: &Value| match code {
                None => {
                    body["data"]["status"] == "replayed"
                        && body["data"]["operation"]["state"] == "expired"
                        && body["data"]["operation"]["tx_hash"].is_null()
                }
                Some(code) => body["error"]["code"] == code,
            };
            let mut run = Run::new(
                "require_approval",
                "require_approval",
                &["propose-transaction", "sign-payment"],
            )
            .await;
            let args = Tool::Pay.prepare_args(&run.f);
            let prepared = run.prepare_route(&args, first_toolset).await;
            assert_eq!(prepared["ok"], true, "{prepared}");
            run.grant(DESTINATIONS[0].0);
            let entry = run.pending().pop().unwrap();
            let mut commit = run.commit_args(args.clone(), &prepared);
            commit["approval_nonce"] = entry.approval_nonce.clone().into();
            run.f.attest(&entry);
            let path = run
                .f
                .server
                .resolve_approval_dir()
                .unwrap()
                .join("operator.toml");
            let mut store = PendingApprovalStore::open(path.clone()).unwrap();
            match mode {
                "rejected" => {
                    store
                        .reject(&entry.approval_nonce, entry.created_at_unix_ms, 600_000)
                        .unwrap();
                }
                "consumed" => {
                    store
                        .consume(
                            &entry.approval_nonce,
                            &"ab".repeat(32),
                            stellar_agent_core::approval::ConsumedOutcome::Unknown,
                        )
                        .unwrap();
                }
                _ => {}
            }
            drop(store);
            // Granted intent consent keeps both routes live through execution.
            let end = if mode == "expired" {
                let consent = stellar_agent_network::policy_state::ApprovalStatus::new(
                    &run.f.server.window_store,
                    run.f.server.security_profile(),
                )
                .find_by_nonce(&entry.approval_nonce)
                .unwrap()
                .unwrap()
                .record
                .consent;
                assert!(
                    consent.is_some(),
                    "the attested canonical consent is granted"
                );
                consent.unwrap().execution_expires_at_ms
            } else {
                entry.expires_at_unix_ms
            };
            let policy_clock = set_query_time_for_test(end);
            let network_clock = stellar_agent_network::clock::set_now_ms_for_test(end);
            run.f.server.clock =
                Arc::new(stellar_agent_core::timefmt::MockClock::new(move || Ok(end)));
            if mode == "expired" {
                let inbox = std::fs::read(&path).unwrap();
                let expired = run.prepare_route(&args, !first_toolset).await;
                assert!(refuses(&expired), "{expired}");
                assert_eq!(
                    std::fs::read(&path).unwrap(),
                    inbox,
                    "the stored answer writes no inbox entry"
                );
                let stored = stellar_agent_network::policy_state::OperationStatus::new(
                    &run.f.server.window_store,
                    run.f.server.security_profile(),
                )
                .view(
                    &stellar_agent_network::policy_state::BusinessId::parse(
                        args["business_id"].as_str().unwrap(),
                    )
                    .unwrap(),
                )
                .unwrap()
                .unwrap();
                assert_eq!(
                    stored.state.wire_name(),
                    "expired",
                    "the window retains the expired operation"
                );
            }
            run.restart();
            let earlier = entry.created_at_unix_ms + 1;
            policy_clock.set(earlier);
            network_clock.set(earlier);
            run.f.server.clock = Arc::new(stellar_agent_core::timefmt::MockClock::new(move || {
                Ok(earlier)
            }));
            let before = std::fs::read(&path).unwrap();
            let reads = run.f.nonce_reads.load(Ordering::SeqCst);
            let stored = || {
                stellar_agent_network::policy_state::OperationStatus::new(
                    &run.f.server.window_store,
                    run.f.server.security_profile(),
                )
                .view(
                    &stellar_agent_network::policy_state::BusinessId::parse(
                        args["business_id"].as_str().unwrap(),
                    )
                    .unwrap(),
                )
                .unwrap()
            };
            let retried = run.prepare_route(&args, !first_toolset).await;
            assert!(
                refuses(&retried),
                "{mode}: retained consent refuses after rollback: {retried}"
            );
            let state_before = stored();
            let window_before = std::fs::read(run.f.server.window_store.path()).unwrap();
            let refused = run.commit_route(commit, !first_toolset).await;
            if mode != "expired" {
                // The inbox decides nothing once the durable record holds a
                // consent, so the commit meets the uniform refusal of a proof
                // that does not verify against that record.
                assert_eq!(
                    refused["error"],
                    wire(&super::common::approval_required_indistinguishable(
                        "operator",
                        super::common::SENDS_NONCE
                    ))["error"],
                    "{mode}: public commit refuses uniformly: {refused}"
                );
                assert_eq!(
                    stored(),
                    state_before,
                    "{mode}: the stored operation is unchanged"
                );
                assert_eq!(
                    std::fs::read(run.f.server.window_store.path()).unwrap(),
                    window_before,
                    "{mode}: the commit writes no window state"
                );
            } else {
                assert!(
                    refuses(&refused),
                    "{mode}: public commit preserves the terminal refusal: {refused}"
                );
            }
            assert_eq!(std::fs::read(&path).unwrap(), before);
            assert_eq!(run.f.nonce_reads.load(Ordering::SeqCst), reads);
            assert_eq!(run.f.seed_reads.load(Ordering::SeqCst), 0);
            assert!(authorizations(&run.f).is_empty());
            assert!(run.control.sent().is_empty());

            let current = now_unix_ms().unwrap();
            policy_clock.set(current);
            network_clock.set(current);
            run.f.server.clock = Arc::new(stellar_agent_core::timefmt::MockClock::new(move || {
                Ok(current)
            }));
            let mut independent = Tool::Pay.prepare_args(&run.f);
            independent["memo_text"] = "independent".into();
            let prepared = run.prepare_route(&independent, !first_toolset).await;
            assert_eq!(
                prepared["ok"], true,
                "{mode}: an unrelated payment can prepare: {prepared}"
            );
            let nonce = prepared["data"]["approval"]["approval_nonce"]
                .as_str()
                .unwrap();
            let entry = run
                .pending()
                .into_iter()
                .find(|entry| entry.approval_nonce == nonce)
                .unwrap();
            let mut commit = run.commit_args(independent, &prepared);
            commit["approval_nonce"] = nonce.into();
            run.f.attest(&entry);
            let proof_now = now_unix_ms().unwrap();
            policy_clock.set(proof_now);
            network_clock.set(proof_now);
            run.f.server.clock = Arc::new(stellar_agent_core::timefmt::MockClock::new(move || {
                Ok(proof_now)
            }));
            let sent = run.commit_route(commit, first_toolset).await;
            assert_eq!(
                sent["ok"], true,
                "{mode}: independent consent can pay: {sent}"
            );
            assert_eq!(run.control.sent().len(), 1);
            assert_eq!(authorizations(&run.f).len(), 1);
            assert_eq!(recorded_amount(&run, "native"), (10, 1));
        }
    }
}

#[tokio::test]
#[serial_test::serial(keyring)]
#[serial_test::serial(clock)]
#[serial_test::serial]
async fn public_direct_and_toolset_payment_audit_bodies_match() {
    let now = now_unix_ms().unwrap();
    let _network_clock = stellar_agent_network::clock::set_now_ms_for_test(now);
    let _policy_clock =
        stellar_agent_core::policy::v1::criteria::state_store::set_query_time_for_test(now);
    let mut bodies = Vec::new();
    for toolset in [false, true] {
        let mut run =
            Run::new_enforced("allow", "allow", &["propose-transaction", "sign-payment"]).await;
        run.f.server.clock = Arc::new(stellar_agent_core::timefmt::MockClock::new(move || Ok(now)));
        let mut args = Tool::Pay.prepare_args(&run.f);
        args["destination"] = DESTINATIONS[2].0.into();
        args["fee"] = "177".into();
        args["memo_text"] = "parity".into();
        run.grant(DESTINATIONS[0].0);
        let prepared = run.prepare_route(&args, toolset).await;
        assert_eq!(prepared["ok"], true, "{prepared}");
        let result = run
            .commit_route(run.commit_args(args, &prepared), toolset)
            .await;
        assert_eq!(result["ok"], true, "{result}");
        let path = &run.f.server.security_profile().audit_log_path;
        stellar_agent_core::audit_log::verify_log(path, None).unwrap();
        let rows: Vec<stellar_agent_core::audit_log::entry::AuditEntry> =
            std::fs::read_to_string(path)
                .unwrap()
                .lines()
                .map(|line| serde_json::from_str(line).unwrap())
                .filter(|entry: &stellar_agent_core::audit_log::entry::AuditEntry| {
                    matches!(
                        entry.event_kind,
                        stellar_agent_core::audit_log::schema::EventKind::ValueActionPending { .. }
                    )
                })
                .collect();
        assert_eq!(rows.len(), 1);
        let mut body: Value =
            serde_json::from_slice(&rows[0].canonical_json_body().unwrap()).unwrap();
        // Canonical hash-input bodies exclude chain authentication fields.
        // Only these random identifiers and the wall timestamp are normalized.
        for key in ["ts", "request_id"] {
            assert!(body.as_object_mut().unwrap().remove(key).is_some(), "{key}");
        }
        // A toolset commit retains its original protocol nonce in the audit.
        // A direct canonical commit has none. Other fields compare below.
        let nonce_id = body.as_object_mut().unwrap().remove("nonce_id");
        assert_eq!(
            nonce_id.is_some_and(|value| !value.is_null()),
            toolset,
            "nonce_id names the toolset commit's protocol nonce only"
        );
        assert_eq!(body["legs"][0]["destination_sha256"], DESTINATIONS[2].1);
        assert_eq!(body["legs"][0]["amount"], "10");
        assert_eq!(body["policy_decision"], "allow");
        assert_eq!(run.control.sent().len(), 1);
        assert_eq!(recorded_amount(&run, "native"), (10, 1));
        assert!(run.pending().is_empty());
        bodies.push(body);
    }
    assert_eq!(
        bodies[0], bodies[1],
        "the canonical payment audit body is independent of the public route"
    );
}

#[tokio::test]
#[serial_test::serial(keyring)]
#[serial_test::serial(clock)]
#[serial_test::serial]
async fn public_composed_rate_counts_once_across_routes_and_restart() {
    for first_toolset in [false, true] {
        let mut run = Run::with_policy(
            "allow",
            "allow",
            &["propose-transaction", "sign-payment"],
            |raw| {
                let mut doc = raw.parse::<toml_edit::DocumentMut>().unwrap();
                for rule in doc["rules"].as_array_of_tables_mut().unwrap().iter_mut() {
                    let outer = rule["match"]["tool"].as_str() == Some("stellar_toolset_invoke");
                    for criterion in rule["criteria"].as_array_mut().unwrap().iter_mut() {
                        let criterion = criterion.as_inline_table_mut().unwrap();
                        if criterion["kind"].as_str() == Some("rate_limit") {
                            criterion.insert("max_calls", if outer { 2_i64 } else { 3_i64 }.into());
                        }
                    }
                }
                doc.to_string()
            },
        )
        .await;
        run.grant(DESTINATIONS[0].0);
        for (index, toolset) in [first_toolset, !first_toolset].into_iter().enumerate() {
            let mut args = Tool::Pay.prepare_args(&run.f);
            args["memo_text"] = format!("rate-{index}").into();
            let prepared = run.prepare_route(&args, toolset).await;
            assert_eq!(prepared["ok"], true, "{prepared}");
            let result = run
                .commit_route(run.commit_args(args, &prepared), toolset)
                .await;
            assert_eq!(result["ok"], true, "{result}");
            assert_eq!(
                recorded_amount(&run, "rate_limit"),
                (i128::try_from(index + 1).unwrap(), index + 1),
                "one shared rate debit per payment"
            );
            run.source_sequence(i64::try_from(index + 2).unwrap());
        }
        run.restart();
        let args = Tool::Pay.prepare_args(&run.f);
        let refused = run.invoke("stellar_pay", args).await;
        assert_eq!(
            refused["error"]["code"], "policy.deny.rate_limit_exceeded",
            "the tighter outer rate survives restart: {refused}"
        );
        assert_eq!(recorded_amount(&run, "rate_limit"), (2, 2));
        assert_eq!(run.control.sent().len(), 2);
        assert_eq!(authorizations(&run.f).len(), 2);
        assert!(run.pending().is_empty());
    }
}

#[tokio::test]
#[serial_test::serial(keyring)]
#[serial_test::serial(clock)]
#[serial_test::serial]
async fn public_amount_boundaries_refuse_before_consent_or_nonce_use() {
    use stellar_xdr::{Limits, OperationBody, ReadXdr, TransactionEnvelope, WriteXdr};
    let run = Run::new_enforced("allow", "allow", &["propose-transaction", "sign-payment"]).await;
    let args = Tool::Pay.prepare_args(&run.f);
    let prepared = run.invoke("stellar_pay", args.clone()).await;
    assert_eq!(prepared["ok"], true, "{prepared}");
    let valid_commit = run.commit_args(args.clone(), &prepared);
    let reads = run.f.nonce_reads.load(Ordering::SeqCst);
    for (amount, message) in [
        (
            "0",
            "validation.amount_malformed: amount_in_stroops is below the minimum of 1 stroops",
        ),
        (
            "-1",
            "amount_in_stroops: not a valid non-negative decimal u64 (stroops)",
        ),
        ("9223372036854775808", "amount_in_stroops exceeds i64 max"),
    ] {
        for action in ["stellar_pay", "stellar_pay_commit"] {
            let mut invalid = if action == "stellar_pay" {
                args.clone()
            } else {
                valid_commit.clone()
            };
            invalid["amount_in_stroops"] = amount.into();
            let result = run
                .f
                .server
                .call_stellar_toolset_invoke(StellarToolsetInvokeArgs {
                    toolset: TOOLSET.into(),
                    action: action.into(),
                    chain_id: Some("stellar:mainnet".into()),
                    args: invalid,
                })
                .await;
            assert!(
                result.is_err(),
                "{action}/{amount}: invalid amount refuses at the public argument boundary: {result:?}"
            );
            let error = result.unwrap_err();
            assert_eq!(error.code, rmcp::model::ErrorCode::INVALID_PARAMS);
            assert_eq!(
                error.message, message,
                "the public amount parser preserves its boundary message"
            );
        }
    }
    for amount in [0, -1] {
        let mut invalid = valid_commit.clone();
        let mut envelope = TransactionEnvelope::from_xdr_base64(
            invalid["envelope_xdr"].as_str().unwrap(),
            Limits::none(),
        )
        .unwrap();
        let TransactionEnvelope::Tx(v1) = &mut envelope else {
            panic!("classic v1 envelope");
        };
        let mut operations = v1.tx.operations.to_vec();
        let OperationBody::Payment(payment) = &mut operations[0].body else {
            panic!("payment");
        };
        payment.amount = amount;
        v1.tx.operations = operations.try_into().unwrap();
        invalid["envelope_xdr"] = envelope.to_xdr_base64(Limits::none()).unwrap().into();
        let result = run
            .f
            .server
            .call_stellar_toolset_invoke(StellarToolsetInvokeArgs {
                toolset: TOOLSET.into(),
                action: "stellar_pay_commit".into(),
                chain_id: Some("stellar:mainnet".into()),
                args: invalid,
            })
            .await;
        assert!(
            result.is_err(),
            "a nonpositive authoritative amount refuses before first-invoke consent: {result:?}"
        );
        let error = result.unwrap_err();
        assert_eq!(error.code, rmcp::model::ErrorCode::INTERNAL_ERROR);
        assert_eq!(
            error.message,
            "toolset.enforcement_error: toolset.invalid_authoritative_amount: authoritative_amount_stroops must be > 0"
        );
    }
    assert!(run.pending().is_empty());
    assert!(!run.grants.exists());
    assert_eq!(run.f.nonce_reads.load(Ordering::SeqCst), reads);
    assert!(authorizations(&run.f).is_empty());
    assert_eq!(run.f.seed_reads.load(Ordering::SeqCst), 0);
    assert!(run.control.sent().is_empty());
    run.grant(DESTINATIONS[0].0);
    let result = run.invoke("stellar_pay_commit", valid_commit).await;
    assert_eq!(
        result["ok"], true,
        "the original valid payment remains usable: {result}"
    );
    assert_eq!(run.control.sent().len(), 1);
    assert_eq!(recorded_amount(&run, "native"), (10, 1));
}

#[tokio::test]
#[serial_test::serial(keyring)]
#[serial_test::serial(clock)]
#[serial_test::serial]
async fn public_grant_schema_and_legacy_lifecycle_preserve_other_payments() {
    use stellar_agent_core::approval::ToolsetGrantStore;
    for case in [
        "unknown",
        "duplicate",
        "missing required",
        "legacy",
        "bad destination",
        "bad attestation",
        "expired",
    ] {
        let run =
            Run::new_enforced("allow", "allow", &["propose-transaction", "sign-payment"]).await;
        let mut args = Tool::Pay.prepare_args(&run.f);
        args["memo_text"] = case.into();
        let prepared = run.invoke("stellar_pay", args.clone()).await;
        assert_eq!(prepared["ok"], true, "{case}: {prepared}");
        let grant = run.grant(run.f.envelope.destination());
        let original = std::fs::read_to_string(&run.grants).unwrap();
        let mut file: toml_edit::DocumentMut = original.parse().unwrap();
        let row = file["grants"][0].as_table_mut().unwrap();
        match case {
            "unknown" => {
                row["future_field"] = toml_edit::value("kept readable");
            }
            "duplicate" => {}
            "missing required" => {
                row.remove("grant_id");
            }
            "legacy" => {
                for field in [
                    "install_id",
                    "package_version",
                    "package_shasum",
                    "attestation_version",
                ] {
                    row.remove(field);
                }
            }
            "bad destination" => {
                row["destination"] = toml_edit::value("not\n\\a\"payment-雪");
            }
            "bad attestation" => {
                row["attestation_blob_b64"] = toml_edit::value("invalid");
            }
            "expired" => {
                row["granted_at_unix_ms"] = toml_edit::value(0);
                row["expires_at_unix_ms"] = toml_edit::value(1);
            }
            _ => unreachable!(),
        }
        let bytes = if case == "duplicate" {
            format!("{original}\n{original}")
        } else {
            file.to_string()
        };
        std::fs::write(&run.grants, &bytes).unwrap();
        let nonce_reads = run.f.nonce_reads.load(Ordering::SeqCst);
        let outcome = run
            .f
            .server
            .call_stellar_toolset_invoke(StellarToolsetInvokeArgs {
                toolset: TOOLSET.into(),
                action: "stellar_pay_commit".into(),
                chain_id: Some("stellar:mainnet".into()),
                args: run.commit_args(args.clone(), &prepared),
            })
            .await;
        if matches!(case, "unknown" | "duplicate") {
            assert!(
                outcome.is_ok(),
                "compatible grant schema reaches the payment handler: {case}: {outcome:?}"
            );
            let result = wire(&outcome.unwrap());
            assert_eq!(
                result["ok"], true,
                "compatible grant schema: {case}: {result}"
            );
            assert_eq!(run.control.sent().len(), 1);
            let mut store =
                ToolsetGrantStore::open(run.grants.clone(), now_unix_ms().unwrap()).unwrap();
            let count = if case == "duplicate" { 2 } else { 1 };
            assert_eq!(
                store.len(),
                count,
                "all stored grant records remain addressable"
            );
            assert_eq!(
                store.revoke_toolset(TOOLSET).unwrap(),
                count,
                "revocation removes every matching record"
            );
            assert!(store.is_empty());
        } else {
            if case == "missing required" {
                let error = outcome.expect_err("an unreadable grant store is an internal error");
                assert!(
                    error
                        .message
                        .starts_with("toolset.enforcement_error: toolset.grant_store_error:"),
                    "{case}: {}",
                    error.message
                );
            } else {
                let (code, message, _) = assert_business_envelope(&outcome.unwrap());
                assert_eq!(
                    code, "toolset.first_invoke_unavailable",
                    "{case}: {message}"
                );
                assert_eq!(message, FIRST_INVOKE_UNAVAILABLE_TEXT, "{case}");
            }
            assert!(run.pending().is_empty(), "{case}");
            assert_eq!(run.f.nonce_reads.load(Ordering::SeqCst), nonce_reads);
            assert!(run.control.sent().is_empty());
            assert!(authorizations(&run.f).is_empty());
            assert_eq!(run.f.seed_reads.load(Ordering::SeqCst), 0);
            assert_eq!(std::fs::read_to_string(&run.grants).unwrap(), bytes);
            if case == "missing required" {
                assert!(matches!(
                    ToolsetGrantStore::open(run.grants.clone(), now_unix_ms().unwrap()),
                    Err(stellar_agent_core::approval::ApprovalError::Toml { .. })
                ));
            } else {
                let mut store =
                    ToolsetGrantStore::open(run.grants.clone(), now_unix_ms().unwrap()).unwrap();
                let count = usize::from(case != "expired");
                assert_eq!(
                    store.len(),
                    count,
                    "invalid-use records remain readable; expiry is collected"
                );
                assert_eq!(store.revoke_toolset(TOOLSET).unwrap(), count);
                // Insertion persists the expiry collection without rewriting any grant term.
                store.insert(grant.clone()).unwrap();
            }
            if case != "missing required" {
                let result = run
                    .invoke(
                        "stellar_pay_commit",
                        run.commit_args(args.clone(), &prepared),
                    )
                    .await;
                assert_eq!(
                    result["ok"], true,
                    "fresh authenticated consent permits the original nonce: {case}: {result}"
                );
                assert_eq!(run.control.sent().len(), 1);
            }
        }
        run.source_sequence(2);
        args["memo_text"] = format!("independent-{case}").into();
        args["business_id"] = uuid::Uuid::new_v4().to_string().into();
        let next = run.prepare_route(&args, false).await;
        assert_eq!(next["ok"], true, "{case}: {next}");
        let sent = run.commit_route(run.commit_args(args, &next), false).await;
        assert_eq!(
            sent["ok"], true,
            "independent direct payment after grant disturbance: {case}: {sent}"
        );
        let effects = if case == "missing required" { 1 } else { 2 };
        assert_eq!(run.control.sent().len(), effects);
        assert_eq!(authorizations(&run.f).len(), effects);
        if case == "missing required" {
            assert_eq!(
                std::fs::read_to_string(&run.grants).unwrap(),
                bytes,
                "unverifiable grant state stays untouched"
            );
        }
    }
}

#[tokio::test]
#[serial_test::serial(keyring)]
#[serial_test::serial(clock)]
#[serial_test::serial]
async fn public_composed_total_epoch_survives_aging_reset_and_restart() {
    use stellar_agent_core::policy::v1::criteria::state_store::{
        PolicyStateStore, StateKey, WindowEntry, WindowLimit,
    };
    use stellar_agent_network::policy_state::{OwnerResetSignature, ResetConsent};
    for first_toolset in [false, true] {
        let mut run = Run::with_policy("allow", "allow", &["propose-transaction", "sign-payment"], |raw| {
            let mut doc = raw.parse::<toml_edit::DocumentMut>().unwrap();
            doc["version"] = toml_edit::value(2);
            for rule in doc["rules"].as_array_of_tables_mut().unwrap().iter_mut() {
                let tool = rule["match"]["tool"].as_str().unwrap();
                if matches!(tool, "stellar_pay" | "stellar_pay_commit" | "stellar_toolset_invoke") {
                    let limit = if tool == "stellar_toolset_invoke" { 100 } else { 200 };
                    rule["criteria"].as_array_mut().unwrap().push(
                        format!("{{ kind = \"total_budget\", asset = \"native\", max_stroops = {limit} }}")
                            .parse::<toml_edit::Value>().unwrap()
                    );
                }
            }
            doc.to_string()
        }).await;
        let now = now_unix_ms().unwrap();
        let digest = run.f.server.verified_policy.as_ref().unwrap().digest();
        let key = StateKey::new("operator", 1, "total:native", 0);
        let old = WindowEntry::new(
            key.clone(),
            now - 100 * 86_400_000,
            40,
            WindowLimit::Total {
                asset: "native".into(),
                max_stroops: 200,
            },
        )
        .with_epoch(Some(digest));
        let window = run.f.server.window_store.clone();
        let profile = run.f.server.security_profile().clone();
        window.record_authorized(&profile, &[old]).unwrap();
        window
            .reset(
                &profile,
                "operator",
                now,
                "reset rolling history",
                "public-total-reset",
                |row| {
                    let owner = ed25519_dalek::SigningKey::from_bytes(&[11; 32]);
                    Ok::<_, ()>(ResetConsent {
                        owner_signature: Some(OwnerResetSignature {
                            owner: owner.verifying_key().to_bytes(),
                            signature: stellar_agent_core::policy::v1::signature::sign(
                                &row.statement_digest(),
                                &owner,
                            ),
                        }),
                    })
                },
                |_, _| Ok(()),
            )
            .unwrap();
        let totals = || {
            let state = PolicyStateStore::new();
            window
                .load_into_at("operator", &profile, &state, now_unix_ms().unwrap())
                .unwrap();
            state.query_epoch(&key, digest).unwrap()
        };
        assert_eq!(totals(), (40, 1), "old total spend survives reset and age");
        run.grant(DESTINATIONS[0].0);
        for (index, amount) in [50, 11, 10].into_iter().enumerate() {
            run.source_sequence(if index == 0 { 1 } else { 2 });
            let mut args = Tool::Pay.prepare_args(&run.f);
            args["amount_in_stroops"] = amount.to_string().into();
            args["memo_id"] = (index as u64).into();
            let route = if index == 0 { first_toolset } else { true };
            let prepared = run.prepare_route(&args, route).await;
            if amount == 11 {
                assert_eq!(
                    prepared["error"]["code"], "policy.deny.total_budget_exhausted",
                    "{prepared}"
                );
                assert_eq!(totals(), (90, 2));
                assert_eq!(run.control.sent().len(), 1);
                continue;
            }
            assert_eq!(prepared["ok"], true, "{prepared}");
            let result = run
                .commit_route(run.commit_args(args, &prepared), route)
                .await;
            assert_eq!(result["ok"], true, "{result}");
            assert_eq!(
                totals(),
                if index == 0 { (90, 2) } else { (100, 3) },
                "one debit in the original policy epoch"
            );
            run.restart();
            assert_eq!(
                run.f.server.verified_policy.as_ref().unwrap().digest(),
                digest
            );
        }
        assert_eq!(run.control.sent().len(), 2);
        assert_eq!(authorizations(&run.f).len(), 2);
        assert!(run.pending().is_empty());
    }
}

#[tokio::test]
#[serial_test::serial(keyring)]
#[serial_test::serial(clock)]
#[serial_test::serial]
async fn public_operation_capacity_expires_waiting_without_releasing_uncertainty() {
    use stellar_agent_network::policy_state::{BusinessId, OperationStatus};
    let run = Run::new_enforced("allow", "allow", &["propose-transaction", "sign-payment"]).await;
    run.grant(DESTINATIONS[0].0);
    let original = Tool::Pay.prepare_args(&run.f);
    let prepared = run.invoke("stellar_pay", original.clone()).await;
    assert_eq!(prepared["ok"], true);
    let sent = run
        .invoke(
            "stellar_pay_commit",
            run.commit_args(original.clone(), &prepared),
        )
        .await;
    assert_eq!(sent["ok"], true, "{sent}");
    let profile = run.f.server.security_profile().clone();
    let window = run.f.server.window_store.clone();
    let status = OperationStatus::new(&window, &profile);
    let original_id = BusinessId::parse(original["business_id"].as_str().unwrap()).unwrap();
    let protected = status.view(&original_id).unwrap().unwrap();
    assert_eq!(protected.state.wire_name(), "sent_outcome_unknown");
    run.source_sequence(2);
    let mut waiting_end = 0;
    for index in 0..16 {
        let mut args = Tool::Pay.prepare_args(&run.f);
        args["memo_id"] = (index + 1).into();
        let next = run.prepare_route(&args, index % 2 == 0).await;
        assert_eq!(next["ok"], true, "waiting slot {index}: {next}");
        let view = status
            .view(&BusinessId::parse(args["business_id"].as_str().unwrap()).unwrap())
            .unwrap()
            .unwrap();
        waiting_end = waiting_end.max(view.waiting_expires_at_ms.unwrap());
    }
    let mut independent = Tool::Pay.prepare_args(&run.f);
    independent["memo_text"] = "after-capacity".into();
    let refused = run.invoke("stellar_pay", independent.clone()).await;
    assert_eq!(refused["error"]["code"], "operation.capacity", "{refused}");
    assert_eq!(run.control.sent().len(), 1);
    assert_eq!(recorded_amount(&run, "native"), (10, 1));
    assert_eq!(status.view(&original_id).unwrap().unwrap(), protected);
    let later = waiting_end + 1;
    let _clock = FrozenInstant::at(later);
    run.source_sequence(2);
    let next = run.invoke("stellar_pay", independent.clone()).await;
    assert_eq!(
        next["ok"], true,
        "expired waiting entries free capacity: {next}"
    );
    assert_eq!(
        status.view(&original_id).unwrap().unwrap(),
        protected,
        "uncertain exposure remains protected"
    );
    assert_eq!(recorded_amount(&run, "native"), (10, 1));
    let result = run
        .invoke("stellar_pay_commit", run.commit_args(independent, &next))
        .await;
    assert_eq!(
        result["ok"], true,
        "independent payment proceeds after capacity recovery: {result}"
    );
    assert_eq!(run.control.sent().len(), 2);
    assert_eq!(authorizations(&run.f).len(), 2);
    assert_eq!(recorded_amount(&run, "native"), (20, 2));
}

#[tokio::test]
#[serial_test::serial(keyring)]
#[serial_test::serial(clock)]
#[serial_test::serial]
async fn public_grant_replacement_after_proof_requires_fresh_resolution() {
    use stellar_agent_core::approval::ToolsetGrantStore;
    for first in [false, true] {
        for replacement in ["revoke", "replace", "reinstall"] {
            let mut run = Run::new(
                "require_approval",
                "allow",
                &["propose-transaction", "sign-payment"],
            )
            .await;
            let original = run.grant(DESTINATIONS[0].0);
            let args = Tool::Pay.prepare_args(&run.f);
            let prepared = run.prepare_route(&args, first).await;
            assert_eq!(prepared["ok"], true, "{prepared}");
            if run.pending().is_empty() {
                let queued = run
                    .commit_route(run.commit_args(args.clone(), &prepared), true)
                    .await;
                assert_eq!(
                    queued["error"]["code"], "policy.approval_required",
                    "{queued}"
                );
            }
            run.source_sequence(8);
            let entry = run.pending().pop().unwrap();
            let mut commit = run.commit_args(args, &prepared);
            commit["approval_nonce"] = entry.approval_nonce.clone().into();
            run.f.attest(&entry);
            let reads = run.f.nonce_reads.load(Ordering::SeqCst);
            let barrier = Arc::new(tokio::sync::Barrier::new(2));
            let arrivals = Arc::new(std::sync::atomic::AtomicUsize::new(0));
            run.f.server.payment_proof_barrier = Some((barrier.clone(), arrivals.clone()));
            let writer = async {
                while arrivals.load(Ordering::SeqCst) == 0 {
                    tokio::task::yield_now().await;
                }
                if replacement == "reinstall" {
                    let _lock =
                        stellar_agent_toolsets_install::lock_toolsets(run.root.path()).unwrap();
                    stellar_agent_toolsets_install::write_toolset_for_test(
                        run.root.path(),
                        TOOLSET,
                        &["propose-transaction", "sign-payment"],
                        &[],
                        "2020-01-01T00:00:00Z",
                        "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
                        &PinKey::from_bytes(zeroize::Zeroizing::new([0x63; 32])),
                    )
                    .unwrap();
                } else {
                    assert_eq!(
                        ToolsetGrantStore::open(run.grants.clone(), now_unix_ms().unwrap())
                            .unwrap()
                            .revoke_toolset(TOOLSET)
                            .unwrap(),
                        1
                    );
                    if replacement == "replace" {
                        let replacement = run.grant(DESTINATIONS[0].0);
                        assert_ne!(
                            replacement.grant_id, original.grant_id,
                            "equal coverage does not preserve the resolved grant identity"
                        );
                    }
                }
                barrier.wait().await;
            };
            let (result, ()) =
                tokio::join!(run.invoke("stellar_pay_commit", commit.clone()), writer);
            assert_eq!(
                result["error"]["code"], "toolset.grant_changed",
                "the public commit refuses a grant removed after proof verification: {result}"
            );
            assert_eq!(
                run.f.nonce_reads.load(Ordering::SeqCst),
                reads,
                "late grant invalidation precedes protocol nonce access"
            );
            assert!(authorizations(&run.f).is_empty());
            assert!(run.control.sent().is_empty());
            assert!(run.f.server.replay_window.lock().await.is_empty());
            run.f.server.payment_proof_barrier = None;
            if replacement == "reinstall" {
                continue;
            }
            if replacement == "revoke" {
                run.grant(DESTINATIONS[0].0);
            }
            let result = run.invoke("stellar_pay_commit", commit).await;
            assert_eq!(
                result["ok"], true,
                "fresh resolution retains the original payment consent and nonce: {result}"
            );
            assert_eq!(authorizations(&run.f).len(), 1);
            assert_eq!(run.control.sent().len(), 1);
            assert_eq!(recorded_amount(&run, "native"), (10, 1));
        }
    }
}

#[tokio::test]
#[serial_test::serial(keyring)]
#[serial_test::serial(clock)]
#[serial_test::serial]
async fn public_toolset_memo_policy_applies_to_every_destination_and_asset() {
    for issued in [false, true] {
        for (destination, _, _) in DESTINATIONS {
            let issuer = stellar_agent_test_support::signed_envelope::account_id_for_seed([7; 32]);
            let asset = if issued {
                format!("USD:{issuer}")
            } else {
                "native".to_owned()
            };
            let run = Run::with_policy("allow", "allow", &["propose-transaction", "sign-payment"], |raw| {
                let mut doc = if issued { raw.replace("\"native\"", &format!("\"{asset}\"")) } else { raw }
                    .parse::<toml_edit::DocumentMut>().unwrap();
                if issued { doc["mainnet"]["cross_check_thresholds"][&asset] = toml_edit::value("100"); }
                let binding = format!("{{ kind = \"memo_binding\", bindings = [{{ destination = \"{}\", kind = \"id\", value = \"7\" }}] }}", DESTINATIONS[0].0)
                    .parse::<toml_edit::Value>().unwrap();
                for rule in doc["rules"].as_array_of_tables_mut().unwrap().iter_mut() {
                    if rule["match"]["tool"].as_str() == Some("stellar_toolset_invoke") {
                        rule["criteria"].as_array_mut().unwrap().push(binding.clone());
                    }
                }
                doc.to_string()
            }).await;
            if issued {
                run.issued_entries("USD", &issuer);
            }
            run.grant_asset(DESTINATIONS[0].0, if issued { &asset } else { "XLM" });
            let mut args = Tool::Pay.prepare_args(&run.f);
            args["destination"] = destination.into();
            args["asset"] = asset.clone().into();
            for memo in [None, Some(8)] {
                args["business_id"] = uuid::Uuid::new_v4().to_string().into();
                args.as_object_mut().unwrap().remove("memo_id");
                if let Some(memo) = memo {
                    args["memo_id"] = memo.into();
                }
                let prepared = run.invoke("stellar_pay", args.clone()).await;
                assert_eq!(
                    prepared["error"]["code"], "policy.deny.memo_binding_mismatch",
                    "the outer preparation policy requires the exact memo, including M accounts: {prepared}"
                );
                let direct = wire(&Tool::Pay.prepare(&run.f.server, &args).await);
                assert_eq!(direct["ok"], true, "{direct}");
                let result = run
                    .invoke("stellar_pay_commit", run.commit_args(args.clone(), &direct))
                    .await;
                assert_eq!(
                    result["error"]["code"], "policy.deny.memo_binding_mismatch",
                    "the outer commit policy requires the exact authoritative memo: {result}"
                );
                assert!(run.pending().is_empty());
                assert!(authorizations(&run.f).is_empty());
                assert!(run.control.sent().is_empty());
            }
            args["business_id"] = uuid::Uuid::new_v4().to_string().into();
            args["memo_id"] = 7.into();
            let prepared = run.invoke("stellar_pay", args.clone()).await;
            assert_eq!(prepared["ok"], true, "{prepared}");
            let result = run
                .invoke("stellar_pay_commit", run.commit_args(args, &prepared))
                .await;
            assert_eq!(
                result["ok"], true,
                "the matching memo permits one independent payment: {result}"
            );
            assert_eq!(run.control.sent().len(), 1);
            assert_eq!(authorizations(&run.f).len(), 1);
        }
    }
}

#[tokio::test]
#[serial_test::serial(keyring)]
#[serial_test::serial(clock)]
#[serial_test::serial]
async fn public_toolset_tombstone_replay_is_status_only() {
    use super::operation_replay_tests::assert_closed_payment;
    use serde_json::json;
    use stellar_agent_network::policy_state::{BusinessId, OperationStatus};
    for first_toolset in [false, true] {
        let mut run =
            Run::new_enforced("allow", "allow", &["propose-transaction", "sign-payment"]).await;
        run.grant(DESTINATIONS[0].0);
        let mut args = Tool::Pay.prepare_args(&run.f);
        args["destination"] = DESTINATIONS[2].0.into();
        if first_toolset {
            args.as_object_mut().unwrap().remove("fee");
        }
        let prepared = run.prepare_route(&args, first_toolset).await;
        assert_eq!(prepared["ok"], true, "{prepared}");
        let commit = run.commit_args(args.clone(), &prepared);
        // Expire the open authorization during the pre-sign oracle observation
        // (after `begin_attempt`, before `authorization.claim()`) so the attempt
        // reaches `NotSent` while still unclaimed (`claimed_ms == None`),
        // allowing tombstone compaction and independent follow-up payments.
        let id = BusinessId::parse(args["business_id"].as_str().unwrap()).unwrap();
        let now = now_unix_ms().unwrap();
        let clock = Arc::new(stellar_agent_network::clock::set_now_ms_for_test(
            now + 10_000,
        ));
        let policy = stellar_agent_core::policy::v1::criteria::state_store::set_query_time_for_test(
            now + 10_000,
        );
        let advance = Arc::downgrade(&clock);
        let hook_store = run.f.server.window_store.clone();
        let hook_profile = run.f.server.security_profile().clone();
        let hook_id = id.clone();
        run.oracle_control.on_request(move |method| {
            if method == "getLatestLedger"
                && OperationStatus::new(&hook_store, &hook_profile)
                    .view(&hook_id)
                    .ok()
                    .flatten()
                    .is_some_and(|view| {
                        view.state == stellar_agent_network::policy_state::OperationState::Sending
                    })
                && let Some(clock) = advance.upgrade()
            {
                clock.set(now + 3_600_000);
            }
        });
        let refused = run.commit_route(commit.clone(), first_toolset).await;
        // The RPC hook moves the network clock on another thread; the policy
        // override must move on this test thread before its next evaluation.
        policy.set(now + 3_600_000);
        run.oracle_control.clear();
        assert_eq!(
            refused["error"]["code"], "network.protected_authorization_refused",
            "{refused}"
        );
        let status =
            OperationStatus::new(&run.f.server.window_store, run.f.server.security_profile());
        assert_eq!(
            status.view(&id).unwrap().unwrap().state.wire_name(),
            "not_sent"
        );
        let after_retention = now
            + 3_600_000
            + stellar_agent_network::policy_state::operations::TERMINAL_RETENTION_MS
            + 60_000;
        let advance = clock.clone();
        super::business_entry::AFTER_STATUS
            .set(Some(Box::new(move || advance.set(after_retention))));
        let mut changed = commit.clone();
        changed["amount_in_stroops"] = "11".into();
        assert_closed_payment(&run.commit_route(changed, first_toolset).await);
        policy.set(after_retention);
        assert!(status.view(&id).unwrap().unwrap().compacted);
        // Tombstones retain no operation kind. The route supplies the conflict wording.
        let Err(conflict) = run.f.server.canonical_commit_target(
            run.f.server.current_protected_policy().unwrap(),
            id.clone(),
            args["source"].as_str().unwrap(),
            stellar_agent_network::policy_state::OperationKind::Claim,
            |_| false,
            |_| unreachable!(),
        ) else {
            panic!("compacted mismatch resumed")
        };
        let conflict = wire(&conflict);
        assert_eq!(conflict["error"]["code"], "operation.business_id_conflict");
        assert!(
            !conflict["error"]["message"]
                .as_str()
                .unwrap()
                .contains("may have paid")
        );
        let before = std::fs::read(run.f.server.window_store.path()).unwrap();
        let other = stellar_agent_test_support::signed_envelope::account_id_for_seed([9; 32]);
        let without_envelope = run.commit_route(args.clone(), false).await;
        if first_toolset {
            assert_eq!(
                without_envelope["data"]["status"], "replayed",
                "default fee: {without_envelope}"
            );
        } else {
            assert_closed_payment(&without_envelope);
        }
        for route in [!first_toolset, first_toolset] {
            for (field, value) in [
                ("amount_in_stroops", json!("11")),
                ("destination", json!(other)),
                ("destination", json!(DESTINATIONS[1].0)),
                ("source", json!(other)),
                ("asset", json!(format!("USD:{other}"))),
                ("memo_id", json!(7)),
            ] {
                let mut changed = commit.clone();
                changed[field] = value;
                assert_closed_payment(&run.commit_route(changed, route).await);
            }
            let result = run.commit_route(commit.clone(), route).await;
            assert_eq!(result["ok"], true, "{result}");
            assert_eq!(result["data"]["status"], "replayed", "{result}");
            assert_eq!(result["data"]["operation"]["state"], "not_sent", "{result}");
            assert_eq!(result["data"]["next"], "none", "{result}");
            assert!(
                result["data"].get("destination").is_none(),
                "a compacted payment replay exposes status without retained destination: {result}"
            );
            assert!(result["data"].get("envelope_xdr").is_none());
            assert!(run.control.sent().is_empty());
            assert_eq!(
                std::fs::read(run.f.server.window_store.path()).unwrap(),
                before
            );
        }
        if first_toolset {
            Arc::make_mut(&mut run.f.server.profile).classic_max_fee_per_op_stroops = Some(200);
            stellar_agent_core::profile::loader::save_to_dir(
                "operator",
                &run.f.server.profile,
                run.f.server.profiles_dir.as_ref().unwrap(),
            )
            .unwrap();
        } else {
            Fixture::write_policy(&run.f.raw.replace("sequence = 7", "sequence = 8"));
        }
        run.restart();
        for route in [false, true] {
            assert_closed_payment(&run.commit_route(commit.clone(), route).await);
            assert_closed_payment(&run.prepare_route(&args, route).await);
        }
        drop((clock, policy));
        let mut independent = Tool::Pay.prepare_args(&run.f);
        independent["memo_id"] = 7.into();
        let prepared = run.invoke("stellar_pay", independent.clone()).await;
        assert_eq!(prepared["ok"], true, "{prepared}");
        let result = run
            .invoke(
                "stellar_pay_commit",
                run.commit_args(independent, &prepared),
            )
            .await;
        assert_eq!(
            result["ok"], true,
            "an independent payment continues after a retained unclaimed terminal refusal: {result}"
        );
        assert_eq!(run.control.sent().len(), 1);
    }

    // Companion check: a failure AFTER `authorization.claim()` (such as a
    // missing keyring seed during lazy signing) keeps `claimed_ms.is_some()`,
    // so it must NOT compact without checked evidence and must keep excluding
    // the `(source, sequence)` pair.
    {
        let run =
            Run::new_enforced("allow", "allow", &["propose-transaction", "sign-payment"]).await;
        run.grant(DESTINATIONS[0].0);
        let mut args = Tool::Pay.prepare_args(&run.f);
        args["destination"] = DESTINATIONS[2].0.into();
        let prepared = run.prepare_route(&args, true).await;
        assert_eq!(prepared["ok"], true, "{prepared}");
        let commit = run.commit_args(args.clone(), &prepared);
        let key = &run.f.server.security_profile().mcp_signer_default;
        let seed = keyring_core::Entry::new(&key.service, &key.account).unwrap();
        let stored = seed.get_password().unwrap();
        seed.delete_credential().unwrap();
        let refused = run.commit_route(commit, true).await;
        seed.set_password(&stored).unwrap();
        assert_eq!(
            refused["error"]["code"], "auth.keyring_not_found",
            "{refused}"
        );
        let id = BusinessId::parse(args["business_id"].as_str().unwrap()).unwrap();
        let status =
            OperationStatus::new(&run.f.server.window_store, run.f.server.security_profile());
        let now = now_unix_ms().unwrap()
            + stellar_agent_network::policy_state::operations::TERMINAL_RETENTION_MS
            + 60_000;
        let clock = stellar_agent_network::clock::set_now_ms_for_test(now);
        let policy =
            stellar_agent_core::policy::v1::criteria::state_store::set_query_time_for_test(now);
        assert!(
            !status.view(&id).unwrap().unwrap().compacted,
            "a post-claim NotSent keeps unresolved pair material and must not compact"
        );
        drop((clock, policy));
        let mut blocked = Tool::Pay.prepare_args(&run.f);
        blocked["memo_id"] = 9.into();
        let prep_blocked = run.invoke("stellar_pay", blocked.clone()).await;
        assert_eq!(prep_blocked["ok"], true, "{prep_blocked}");
        let blocked_res = run
            .invoke(
                "stellar_pay_commit",
                run.commit_args(blocked, &prep_blocked),
            )
            .await;
        assert_eq!(
            blocked_res["error"]["code"], "submission.tx_already_submitted",
            "post-claim refusal must retain pair exclusion: {blocked_res}"
        );
        assert!(run.control.sent().is_empty());
    }
}

#[tokio::test]
#[serial_test::serial(keyring)]
#[serial_test::serial(clock)]
#[serial_test::serial]
async fn canonical_toolset_commit_names_missing_proof_fields() {
    let run = Run::new_enforced("allow", "allow", &["propose-transaction", "sign-payment"]).await;
    run.grant(DESTINATIONS[0].0);
    let mut args = Tool::Pay.prepare_args(&run.f);
    let prepared = run.prepare_route(&args, false).await;
    assert_eq!(prepared["ok"], true, "{prepared}");
    args["envelope_xdr"] = prepared["data"]["envelope_xdr"].clone();
    let result = run.invoke_raw("stellar_pay_commit", args).await;
    assert_eq!(result.is_error, Some(true));
    assert_eq!(
        crate::tools::common::tests::mainnet::answer_text(&result),
        "stellar_pay_commit: missing fields: nonce, expires_at_unix_ms"
    );
    assert!(run.control.sent().is_empty());
}

/// On a canonical record a toolset commit signs only an envelope of the
/// stored intent: an envelope this server prepared for another intent, under
/// another id, refuses the conflict with either commit arguments and sends
/// nothing.
#[tokio::test]
#[serial_test::serial(keyring)]
#[serial_test::serial(clock)]
#[serial_test::serial]
async fn public_toolset_commit_of_another_intent_under_a_canonical_id_refuses() {
    use stellar_agent_network::policy_state::{BusinessId, OperationStatus, SlotKind};
    for other in ["memo", "amount", "fee"] {
        let run =
            Run::new_enforced("allow", "allow", &["propose-transaction", "sign-payment"]).await;
        run.grant(DESTINATIONS[0].0);
        let args = Tool::Pay.prepare_args(&run.f);
        let prepared = run.prepare_route(&args, false).await;
        assert_eq!(prepared["ok"], true, "{prepared}");
        let id = BusinessId::parse(args["business_id"].as_str().unwrap()).unwrap();
        let status =
            OperationStatus::new(&run.f.server.window_store, run.f.server.security_profile());
        let stored = status.view(&id).unwrap().unwrap();
        assert_eq!(stored.slot_kind, SlotKind::Canonical);
        let mut foreign = Tool::Pay.prepare_args(&run.f);
        match other {
            "memo" => foreign["memo_text"] = "another".into(),
            "amount" => foreign["amount_in_stroops"] = "11".into(),
            _ => foreign["fee"] = "200".into(),
        }
        let envelope = run.prepare_route(&foreign, true).await;
        assert_eq!(envelope["ok"], true, "{other}: {envelope}");
        let foreign_id = BusinessId::parse(foreign["business_id"].as_str().unwrap()).unwrap();
        let foreign_view = status.view(&foreign_id).unwrap().unwrap();
        let window = std::fs::read(run.f.server.window_store.path()).unwrap();
        let mut under_canonical = foreign.clone();
        under_canonical["business_id"] = args["business_id"].clone();
        for commit in [
            run.commit_args(under_canonical, &envelope),
            run.commit_args(args.clone(), &envelope),
        ] {
            let refused = run.commit_route(commit, true).await;
            assert_eq!(
                refused["error"]["code"], "operation.business_id_conflict",
                "{other}: {refused}"
            );
            assert!(run.control.sent().is_empty(), "{other}");
            assert!(authorizations(&run.f).is_empty(), "{other}");
            assert_eq!(status.view(&id).unwrap().unwrap(), stored, "{other}");
            assert_eq!(
                status.view(&foreign_id).unwrap().unwrap(),
                foreign_view,
                "{other}"
            );
            assert_eq!(
                std::fs::read(run.f.server.window_store.path()).unwrap(),
                window,
                "{other}: the refusal writes no record"
            );
        }
    }
}

/// The requests on the primary after the first `skip`, in order; a ledger read
/// names its entry.
async fn primary_requests(run: &Run, skip: usize) -> Vec<String> {
    use stellar_agent_test_support::xdr_fixtures::account_ledger_key_xdr;
    let source = account_ledger_key_xdr(run.f.envelope.source());
    let destination = account_ledger_key_xdr(DESTINATIONS[0].0);
    let requests = run._primary.received_requests().await.unwrap();
    requests
        .iter()
        .skip(skip)
        .map(|request| {
            let body: Value = serde_json::from_slice(&request.body).unwrap();
            match body["params"]["keys"][0].as_str() {
                Some(key) if key == source => "source".to_owned(),
                Some(key) if key == destination => "destination".to_owned(),
                Some(_) => "memo".to_owned(),
                None => body["method"].as_str().unwrap().to_owned(),
            }
        })
        .collect()
}

/// One payment keeps one open attempt across every route and record kind:
/// after a commit sends and leaves its outcome unknown, a commit of the same
/// id on the other route sends nothing and keeps the one attempt. Each first
/// commit reads the primary in its record's fixed order.
#[tokio::test]
#[serial_test::serial(keyring)]
#[serial_test::serial(clock)]
#[serial_test::serial]
async fn public_open_attempt_is_one_across_routes() {
    use stellar_agent_network::policy_state::{BusinessId, OperationStatus};
    for (envelope, first_toolset) in [(false, false), (false, true), (true, false), (true, true)] {
        let label = format!("envelope={envelope} first_toolset={first_toolset}");
        let run =
            Run::new_enforced("allow", "allow", &["propose-transaction", "sign-payment"]).await;
        run.grant(DESTINATIONS[0].0);
        let (args, prepared) = if envelope {
            retained_envelope_payment(&run, None).await
        } else {
            let args = Tool::Pay.prepare_args(&run.f);
            let prepared = run.prepare_route(&args, first_toolset).await;
            (args, prepared)
        };
        assert_eq!(prepared["ok"], true, "{label}: {prepared}");
        let commit = |toolset: bool| {
            // A direct commit of a stored intent names only its business id.
            if envelope || toolset {
                run.commit_args(args.clone(), &prepared)
            } else {
                args.clone()
            }
        };
        let prepared_requests = primary_requests(&run, 0).await.len();
        let sent = run.commit_route(commit(first_toolset), first_toolset).await;
        assert_eq!(sent["ok"], true, "{label}: {sent}");
        // The envelope route reads the source first; a stored intent is rebuilt
        // from a source read after the payment facts and a second readiness check.
        let facts = if envelope {
            "source destination memo"
        } else {
            "destination memo getHealth getLedgers source"
        };
        assert_eq!(
            primary_requests(&run, prepared_requests).await.join(" "),
            format!(
                "getNetwork getHealth getLedgers {facts} getHealth getLedgers \
                 getNetwork source getNetwork source sendTransaction getTransaction"
            ),
            "{label}"
        );
        let id = BusinessId::parse(args["business_id"].as_str().unwrap()).unwrap();
        let status =
            OperationStatus::new(&run.f.server.window_store, run.f.server.security_profile());
        let open = status.view(&id).unwrap().unwrap();
        assert_eq!(open.state.wire_name(), "sent_outcome_unknown");
        assert_eq!(open.attempts, 1);
        assert_eq!(run.control.sent().len(), 1);
        let again = run
            .commit_route(commit(!first_toolset), !first_toolset)
            .await;
        assert_ne!(again["data"]["status"], "submitted", "{label}: {again}");
        assert_eq!(run.control.sent().len(), 1, "{label}: {again}");
        assert_eq!(authorizations(&run.f).len(), 1);
        let kept = status.view(&id).unwrap().unwrap();
        assert_eq!(kept.attempts, 1, "{label}: {again}");
        assert_eq!(kept.state.wire_name(), "sent_outcome_unknown");
    }
}

/// Fills the inbox with live copies of its first entry up to the 4,096-entry
/// capacity, so the next entry write refuses, and returns the bytes before.
fn fill_inbox(run: &Run) -> (std::path::PathBuf, String) {
    let path = run
        .f
        .server
        .resolve_approval_dir()
        .unwrap()
        .join("operator.toml");
    let before = std::fs::read_to_string(&path).unwrap();
    let mut file: toml_edit::DocumentMut = before.parse().unwrap();
    let template = file["pending"][0].as_table().unwrap().clone();
    let entries = file["pending"].as_array_of_tables_mut().unwrap();
    while entries.len() < 4096 {
        let mut entry = template.clone();
        entry["approval_nonce"] = toml_edit::value(format!("capacity{:014}", entries.len()));
        entries.push(entry);
    }
    std::fs::write(&path, file.to_string()).unwrap();
    (path, before)
}

/// A first preparation whose record opens and whose inbox entry write then
/// refuses leaves the record without an entry, as a crash between the two
/// writes does. The retry on either route queues a new entry.
///
/// On a canonical record the entry spans the decision's whole lifetime and
/// ends with the record's waiting window, so the consent to the stored intent
/// admits the commit. On an envelope record the entry starts at the retry and
/// ends with the window.
#[tokio::test(flavor = "current_thread")]
#[serial_test::serial(keyring)]
#[serial_test::serial(clock)]
#[serial_test::serial]
async fn public_retry_after_a_lost_first_entry_completes() {
    use stellar_agent_network::policy_state::{
        ApprovalStatus, BusinessId, OperationStatus, SlotKind,
    };
    for (first_toolset, retry_toolset) in
        [(false, false), (false, true), (true, true), (true, false)]
    {
        let label = format!("first_toolset={first_toolset} retry_toolset={retry_toolset}");
        let base = now_unix_ms().unwrap();
        let _core = stellar_agent_core::timefmt::test_clock::install(Arc::new(
            stellar_agent_core::timefmt::MockClock::new(move || Ok(base)),
        ));
        let network = stellar_agent_network::clock::set_now_ms_for_test(base);
        let policy =
            stellar_agent_core::policy::v1::criteria::state_store::set_query_time_for_test(base);
        let run = Run::new(
            "allow",
            "require_approval",
            &["propose-transaction", "sign-payment"],
        )
        .await;
        run.grant(DESTINATIONS[0].0);
        let mut other = Tool::Pay.prepare_args(&run.f);
        other["amount_in_stroops"] = "9".into();
        let other = run.prepare_route(&other, false).await;
        assert_eq!(other["ok"], true, "{label}: {other}");
        let (path, before) = fill_inbox(&run);
        let args = Tool::Pay.prepare_args(&run.f);
        // The retry remains inside the signed window with a sendable remainder.
        let opened_at = base - 5_000;
        network.set(opened_at);
        policy.set(opened_at);
        let lost = if first_toolset {
            run.f
                .server
                .call_stellar_toolset_invoke(StellarToolsetInvokeArgs {
                    toolset: TOOLSET.into(),
                    action: "stellar_pay".into(),
                    chain_id: Some("stellar:mainnet".into()),
                    args: args.clone(),
                })
                .await
        } else {
            Tool::Pay.prepare_result(&run.f.server, &args).await
        };
        network.set(base);
        policy.set(base);
        assert_eq!(
            now_unix_ms().unwrap(),
            base,
            "{label}: core clock stays pinned"
        );
        assert_eq!(
            stellar_agent_network::clock::now_ms().unwrap(),
            base,
            "{label}: network clock returns explicitly to base"
        );
        assert!(
            !lost
                .as_ref()
                .is_ok_and(|result| result.is_error != Some(true)),
            "{label}: the first entry write refuses"
        );
        let id = BusinessId::parse(args["business_id"].as_str().unwrap()).unwrap();
        let status =
            OperationStatus::new(&run.f.server.window_store, run.f.server.security_profile());
        let opened = status.view(&id).unwrap().unwrap();
        assert_eq!(opened.slot_kind, SlotKind::Canonical, "{label}");
        let approvals =
            ApprovalStatus::new(&run.f.server.window_store, run.f.server.security_profile());
        assert!(
            approvals
                .find_by_operation(opened.operation_id)
                .unwrap()
                .is_none(),
            "{label}: no approval record opened"
        );
        std::fs::write(&path, before).unwrap();
        let retried = if retry_toolset {
            run.f
                .server
                .call_stellar_toolset_invoke(StellarToolsetInvokeArgs {
                    toolset: TOOLSET.into(),
                    action: "stellar_pay".into(),
                    chain_id: Some("stellar:mainnet".into()),
                    args: args.clone(),
                })
                .await
        } else {
            Tool::Pay.prepare_result(&run.f.server, &args).await
        }
        .map(|result| wire(&result))
        .map_err(|error| error.message.to_string());
        assert!(
            retried.as_ref().is_ok_and(|body| body["ok"] == true),
            "{label}: the retry queues a new entry: {retried:?}"
        );
        let prepared = retried.unwrap();
        let nonce = prepared["data"]["approval"]["approval_nonce"]
            .as_str()
            .unwrap()
            .to_owned();
        let entry = run
            .pending()
            .into_iter()
            .find(|entry| entry.approval_nonce == nonce)
            .unwrap();
        let (created, waiting_end) = (
            opened.created_at_ms.unwrap(),
            opened.waiting_expires_at_ms.unwrap(),
        );
        assert_eq!(entry.expires_at_unix_ms, waiting_end, "{label}");
        assert_eq!(
            (entry.created_at_unix_ms, waiting_end - created),
            (created, 60_000),
            "{label}: canonical consent spans the full decision lifetime"
        );
        let mut commit = run.commit_args(args.clone(), &prepared);
        commit["approval_nonce"] = nonce.clone().into();
        run.f.attest(&entry);
        let sent = run.commit_route(commit, retry_toolset).await;
        assert_eq!(sent["ok"], true, "{label}: {sent}");
        assert_eq!(run.control.sent().len(), 1, "{label}");
        assert_eq!(
            approvals
                .find_by_operation(opened.operation_id)
                .unwrap()
                .unwrap()
                .record
                .nonce,
            nonce,
            "{label}"
        );
    }
}

/// The canonical toolset continuation keeps its authority and readiness
/// barriers before any signing-key read, send or mint: a revoked grant, an
/// unready endpoint, and a consumed continuation presented again. After the
/// revoked grant, the direct commit sends the toolset's preparation once.
#[tokio::test]
#[serial_test::serial(keyring)]
#[serial_test::serial(clock)]
#[serial_test::serial]
async fn canonical_toolset_continuation_preserves_authority_and_readiness_barriers() {
    for (case, routed) in [
        ("revoked_grant", "allow"),
        ("revoked_grant", "require_approval"),
        ("unready", "allow"),
        ("consumed", "allow"),
    ] {
        let run = Run::new("allow", routed, &["propose-transaction", "sign-payment"]).await;
        let args = Tool::Pay.prepare_args(&run.f);
        let prepared = run.prepare_route(&args, true).await;
        assert_eq!(prepared["ok"], true, "{case}: {prepared}");
        run.grant(args["destination"].as_str().unwrap());
        run.source_sequence(8);
        let commit = run.commit_args(args, &prepared);
        match case {
            "revoked_grant" => {
                let mut store = stellar_agent_core::approval::ToolsetGrantStore::open(
                    run.grants.clone(),
                    now_unix_ms().unwrap(),
                )
                .unwrap();
                assert_eq!(store.revoke_toolset(TOOLSET).unwrap(), 1);
            }
            "unready" => run.control.unhealthy.store(true, Ordering::SeqCst),
            "consumed" => {
                let first = run.invoke("stellar_pay_commit", commit.clone()).await;
                assert_eq!(first["ok"], true, "{first}");
                assert_eq!(run.control.sent().len(), 1);
            }
            _ => unreachable!(),
        }
        let seeds = run.f.seed_reads.load(Ordering::SeqCst);
        let sent = run.control.sent().len();
        let minted = authorizations(&run.f).len();
        let pending_nonces = || {
            run.pending()
                .into_iter()
                .map(|entry| entry.approval_nonce)
                .collect::<Vec<_>>()
        };
        let waiting = pending_nonces();
        assert_eq!(waiting.len(), usize::from(routed == "require_approval"));
        let raw = run
            .f
            .server
            .call_stellar_toolset_invoke(StellarToolsetInvokeArgs {
                toolset: TOOLSET.to_owned(),
                action: "stellar_pay_commit".to_owned(),
                chain_id: Some("stellar:mainnet".to_owned()),
                args: commit.clone(),
            })
            .await;
        match case {
            // Without its grant the toolset cannot pay, and nothing is queued.
            "revoked_grant" => {
                let (code, message, _) = assert_business_envelope(&raw.unwrap());
                assert_eq!(code, "toolset.first_invoke_unavailable", "{message}");
                assert_eq!(message, FIRST_INVOKE_UNAVAILABLE_TEXT);
                assert_eq!(
                    pending_nonces(),
                    waiting,
                    "the approval of the preparation stays, and none is added"
                );
            }
            "unready" => {
                let result = wire(&raw.unwrap());
                assert_eq!(
                    result["error"]["code"], "network.endpoint_not_ready",
                    "{result}"
                );
            }
            // The consumed continuation answers its stored operation.
            "consumed" => {
                let result = wire(&raw.unwrap());
                assert_eq!(result["data"]["status"], "replayed", "{result}");
                assert_eq!(
                    result["data"]["operation"]["state"], "sent_outcome_unknown",
                    "{result}"
                );
            }
            _ => unreachable!(),
        }
        assert_eq!(
            run.f.seed_reads.load(Ordering::SeqCst),
            seeds,
            "{case}: no signer read"
        );
        assert_eq!(run.control.sent().len(), sent, "{case}: nothing sent");
        assert_eq!(authorizations(&run.f).len(), minted, "{case}: no mint");
        if (case, routed) == ("revoked_grant", "allow") {
            // The refused call left the toolset's preparation usable.
            let paid = run.commit_route(commit, false).await;
            assert_eq!(paid["ok"], true, "{paid}");
            assert_eq!(run.control.sent().len(), 1, "one send");
        }
    }
}

/// The on-chain deadline, in Unix seconds, of the unsigned or signed
/// envelope `xdr`.
fn envelope_deadline(xdr: &str) -> u64 {
    use stellar_xdr::{Limits, Preconditions, ReadXdr as _, TransactionEnvelope};
    let TransactionEnvelope::Tx(envelope) =
        TransactionEnvelope::from_xdr_base64(xdr, Limits::none()).unwrap()
    else {
        panic!("a classic envelope")
    };
    let Preconditions::Time(bounds) = envelope.tx.cond else {
        panic!("a deadline")
    };
    bounds.max_time.0
}

/// A canonical payment prepared under an approval of a 60-second rule
/// stores a deadline strictly before that decision's end. The toolset
/// commit refreshes that deadline under the consent's execution window.
#[tokio::test]
#[serial_test::serial(keyring)]
#[serial_test::serial(clock)]
#[serial_test::serial]
async fn public_canonical_preparation_stores_a_deadline_its_toolset_commit_refreshes() {
    let run = Run::new(
        "allow",
        "require_approval",
        &["propose-transaction", "sign-payment"],
    )
    .await;
    run.grant(DESTINATIONS[0].0);
    let args = Tool::Pay.prepare_args(&run.f);
    let prepared = run.prepare_route(&args, false).await;
    assert_eq!(prepared["ok"], true, "{prepared}");
    let entry = run.pending().pop().unwrap();
    let end_ms = entry.created_at_unix_ms + 60_000;
    assert_eq!(entry.expires_at_unix_ms, end_ms, "the decision's 60 s end");
    let deadline = envelope_deadline(prepared["data"]["envelope_xdr"].as_str().unwrap());
    assert_eq!(
        deadline,
        (end_ms - 1) / 1_000,
        "the stored deadline is the last whole second before the decision's end"
    );
    assert!(deadline * 1_000 < end_ms);
    let mut commit = run.commit_args(args, &prepared);
    commit["approval_nonce"] = entry.approval_nonce.clone().into();
    run.f.attest(&entry);
    let sent = run.commit_route(commit, true).await;
    assert_eq!(sent["ok"], true, "{sent}");
    let sent = run.control.sent();
    assert_eq!(sent.len(), 1);
    assert!(envelope_deadline(&sent[0]) >= deadline);
    assert!(envelope_deadline(&sent[0]) * 1_000 < now_unix_ms().unwrap() + 60_000);
}

/// A canonical payment prepared on a whole second under an approval of a
/// 60-second rule has a decision that ends on a whole second. The stored
/// deadline is that second minus one, strictly before the end.
#[tokio::test]
#[serial_test::serial(keyring)]
#[serial_test::serial(clock)]
#[serial_test::serial]
async fn public_canonical_preparation_ending_on_a_whole_second_stores_the_second_before() {
    let run = Run::new(
        "allow",
        "require_approval",
        &["propose-transaction", "sign-payment"],
    )
    .await;
    run.grant(DESTINATIONS[0].0);
    let args = Tool::Pay.prepare_args(&run.f);
    let whole_ms = now_unix_ms().unwrap() / 1_000 * 1_000;
    let network = stellar_agent_network::clock::set_now_ms_for_test(whole_ms);
    let policy =
        stellar_agent_core::policy::v1::criteria::state_store::set_query_time_for_test(whole_ms);
    let prepared = run.prepare_route(&args, false).await;
    drop((network, policy));
    assert_eq!(prepared["ok"], true, "{prepared}");
    let entry = run.pending().pop().unwrap();
    let end_ms = whole_ms + 60_000;
    assert_eq!(entry.expires_at_unix_ms, end_ms, "the decision's 60 s end");
    assert_eq!(end_ms % 1_000, 0, "the decision ends on a whole second");
    let deadline = envelope_deadline(prepared["data"]["envelope_xdr"].as_str().unwrap());
    assert_eq!(
        deadline,
        end_ms / 1_000 - 1,
        "the stored deadline is the second before the decision's end"
    );
}

/// Both preparation origins clip the fresh candidate to the consent execution end.
/// Direct-first preparation allows; toolset-first preparation already queues consent.
#[tokio::test]
#[serial_test::serial(keyring)]
#[serial_test::serial(clock)]
#[serial_test::serial]
async fn public_toolset_commit_clips_to_consent_execution_end() {
    for first in [false, true] {
        let run = Run::new(
            "require_approval",
            "allow",
            &["propose-transaction", "sign-payment"],
        )
        .await;
        run.grant(DESTINATIONS[0].0);
        let args = Tool::Pay.prepare_args(&run.f);
        let prepared = run.prepare_route(&args, first).await;
        assert_eq!(prepared["ok"], true, "{prepared}");
        assert_eq!(run.pending().len(), usize::from(first));
        let proofless = run.commit_args(args.clone(), &prepared);
        let queued = run.commit_route(proofless.clone(), true).await;
        assert_eq!(
            queued["error"]["code"], "policy.approval_required",
            "{queued}"
        );
        let entry = run.pending().pop().unwrap();
        let consent_ms = now_unix_ms().unwrap();
        let _network = stellar_agent_network::clock::set_now_ms_for_test(consent_ms);
        let _policy =
            stellar_agent_core::policy::v1::criteria::state_store::set_query_time_for_test(
                consent_ms,
            );
        let _wall = install_wall_clock(Arc::new(stellar_agent_core::timefmt::MockClock::new(
            move || Ok(consent_ms),
        )));
        let mut commit = proofless.clone();
        commit["approval_nonce"] = entry.approval_nonce.clone().into();
        run.f.attest(&entry);
        run.source_sequence(8);
        let sent = run.commit_route(commit, true).await;
        assert_eq!(sent["ok"], true, "{sent}");
        let envelopes = run.control.sent();
        assert_eq!(envelopes.len(), 1);
        assert_eq!(
            envelope_deadline(&envelopes[0]),
            (consent_ms + 60_000 - 1) / 1000
        );
        assert!(envelope_deadline(&envelopes[0]) < consent_ms / 1000 + 120);
        assert!(envelope_deadline(&envelopes[0]) * 1000 > now_unix_ms().unwrap() + 30_000);
        let decoded = stellar_agent_core::envelope_decode::decode_authoritative_args(
            &envelopes[0],
            "stellar_pay_commit",
        )
        .unwrap();
        assert_eq!(decoded["sequence_number"], 9);
        let replay = run.commit_route(proofless, false).await;
        assert_eq!(replay["data"]["status"], "replayed", "{replay}");
        assert_eq!(run.control.sent().len(), 1);
    }
}

/// Primary endpoint SUCCESS on `stellar_toolset_invoke` (`stellar_pay_commit`)
/// under both policy-allowed and approval-required rules leaves the mainnet
/// receipt unresolved (`Pending`, `ledger: None`), keeps the operation in
/// `SentOutcomeUnknown` with held accounting and zero checked decisions.
#[tokio::test]
#[serial_test::serial(keyring)]
#[serial_test::serial(clock)]
#[serial_test::serial]
async fn toolset_primary_success_keeps_receipt_unresolved() {
    use stellar_agent_core::profile::receipt::{ReceiptStatus, ReceiptStore};
    use stellar_agent_network::policy_state::{
        ApprovalState, ApprovalStatus, BusinessId, OperationState, OperationStatus,
    };

    for approval in [false, true] {
        let decision = if approval {
            "require_approval"
        } else {
            "allow"
        };
        let run =
            Run::new_enforced(decision, decision, &["propose-transaction", "sign-payment"]).await;
        run.grant(DESTINATIONS[0].0);
        run.oracle_control
            .transaction_unknown
            .store(true, Ordering::SeqCst);
        let args = Tool::Pay.prepare_args(&run.f);
        let bid = BusinessId::parse(args["business_id"].as_str().unwrap()).unwrap();
        let prepared = run.prepare_route(&args, true).await;
        assert_eq!(prepared["ok"], true, "approval={approval}: {prepared}");
        let mut commit = run.commit_args(args, &prepared);
        let approval_nonce = if approval {
            let entry = run.pending().pop().unwrap();
            commit["approval_nonce"] = entry.approval_nonce.clone().into();
            run.deliver_approval(&entry);
            Some(entry.approval_nonce)
        } else {
            None
        };
        let result = run.commit_route(commit, true).await;
        assert_eq!(result["ok"], true, "approval={approval}: {result}");
        let tx_hash = result["data"]["tx_hash"].as_str().unwrap().to_owned();
        assert_eq!(run.f.seed_reads.load(Ordering::SeqCst), 1);
        assert_eq!(run.control.sent().len(), 1);

        let receipts = ReceiptStore::open(&run.f.server.profile_name_for_approval())
            .unwrap()
            .all()
            .unwrap();
        assert_eq!(receipts.len(), 1);
        assert_eq!(receipts[0].status, ReceiptStatus::Pending);
        assert_eq!(receipts[0].ledger, None);
        assert!(receipts[0].submitted);
        assert_eq!(receipts[0].tx_hash, tx_hash);
        assert!(receipts[0].settlement_decision_id.is_none());
        if let Some(nonce) = approval_nonce {
            assert_eq!(receipts[0].approval_nonce.as_deref(), Some(nonce.as_str()));
            let approval_record =
                ApprovalStatus::new(&run.f.server.window_store, run.f.server.security_profile())
                    .find_by_nonce(&nonce)
                    .unwrap()
                    .expect("approval record retained");
            assert_eq!(approval_record.record.state, ApprovalState::Consumed);
        }

        let status =
            OperationStatus::new(&run.f.server.window_store, run.f.server.security_profile());
        let op = status.view(&bid).unwrap().unwrap();
        assert_eq!(op.state, OperationState::SentOutcomeUnknown);
        assert_eq!(op.attempts, 1);
        assert!(status.committed_decisions(None).unwrap().is_empty());
        assert!(
            run.f
                .server
                .window_store
                .pending_reservations(run.f.server.security_profile())
                .unwrap()
                .iter()
                .any(|h| h.tx_hash == tx_hash)
        );
    }
}

/// A toolset payment prepared before A submits (with a distinct `max_time`)
/// refuses before signing when A's `(source, sequence)` pair remains unresolved,
/// returning owner-only details naming only A's transaction hash.
#[tokio::test]
#[serial_test::serial(keyring)]
#[serial_test::serial(clock)]
#[serial_test::serial]
async fn toolset_unresolved_pair_refuses_before_signing() {
    use stellar_agent_core::profile::receipt::{ReceiptStatus, ReceiptStore};
    use stellar_agent_network::policy_state::{BusinessId, OperationStatus};

    let mut run =
        Run::new_enforced("allow", "allow", &["propose-transaction", "sign-payment"]).await;
    run.grant(DESTINATIONS[0].0);
    let base_ms = now_unix_ms().unwrap();
    let clock = stellar_agent_network::clock::set_now_ms_for_test(base_ms);
    let policy =
        stellar_agent_core::policy::v1::criteria::state_store::set_query_time_for_test(base_ms);
    run.control
        .clock_secs
        .store(base_ms / 1_000, Ordering::SeqCst);
    run.oracle_control
        .clock_secs
        .store(base_ms / 1_000, Ordering::SeqCst);

    // Prepare A, then advance clock 5s and prepare B before A submits.
    let a_args = Tool::Pay.prepare_args(&run.f);
    let a_prep = run.prepare_route(&a_args, true).await;
    assert_eq!(a_prep["ok"], true, "{a_prep}");

    clock.set(base_ms + 5_000);
    policy.set(base_ms + 5_000);
    run.control
        .clock_secs
        .store((base_ms + 5_000) / 1_000, Ordering::SeqCst);
    run.oracle_control
        .clock_secs
        .store((base_ms + 5_000) / 1_000, Ordering::SeqCst);
    let mut b_args = Tool::Pay.prepare_args(&run.f);
    let b_bid = b_args["business_id"].as_str().unwrap().to_owned();
    b_args["fee"] = "101".into();
    let b_prep = run.prepare_route(&b_args, true).await;
    assert_eq!(b_prep["ok"], true, "{b_prep}");
    let b_commit = run.commit_args(b_args, &b_prep);

    // Submit A via toolset (primary SUCCESS, oracle NOT_FOUND).
    run.oracle_control
        .transaction_unknown
        .store(true, Ordering::SeqCst);
    let a_sent = run
        .commit_route(run.commit_args(a_args, &a_prep), true)
        .await;
    assert_eq!(a_sent["ok"], true, "{a_sent}");
    let a_tx_hash = a_sent["data"]["tx_hash"].as_str().unwrap().to_owned();
    let profile_name = run.f.server.profile_name_for_approval();
    let receipts_before = ReceiptStore::open(&profile_name).unwrap().all().unwrap();
    assert_eq!(receipts_before.len(), 1);
    assert_eq!(receipts_before[0].status, ReceiptStatus::Pending);
    let auths_before = authorizations(&run.f);

    // Restart and submit B via toolset -> refuses pre-sign with owner-only details.
    run.restart();
    let refused = run.commit_route(b_commit, true).await;
    assert_eq!(refused["ok"], false, "{refused}");
    assert_eq!(
        refused["error"]["code"], "submission.tx_already_submitted",
        "{refused}"
    );
    assert_eq!(
        refused["error"]["details"]["tx_hash"], a_tx_hash,
        "{refused}"
    );
    assert!(refused["error"]["details"].get("envelope_hash").is_none());
    assert!(
        refused["error"]["details"]
            .get("earliest_retry_ms")
            .is_none()
    );
    assert!(
        refused["error"]["details"]["recovery"]
            .get("earliest_retry_ms")
            .is_none()
    );
    assert_eq!(
        refused["error"]["details"]["recovery"]["retry_time_unavailable"],
        "MissingBound"
    );
    assert!(!refused.to_string().contains(&b_bid));
    assert_eq!(run.f.seed_reads.load(Ordering::SeqCst), 1);
    assert_eq!(run.control.sent().len(), 1);
    assert_eq!(
        ReceiptStore::open(&profile_name).unwrap().all().unwrap(),
        receipts_before
    );
    assert_eq!(authorizations(&run.f), auths_before);
    let b_view = OperationStatus::new(&run.f.server.window_store, run.f.server.security_profile())
        .view(&BusinessId::parse(&b_bid).unwrap())
        .unwrap()
        .unwrap();
    assert_eq!(b_view.attempts, 0);
    drop((clock, policy));
}

/// Synchronized concurrent toolset payment commit vs direct payment commit at
/// the same `(source, sequence)` admits exactly one signer and one send.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[serial_test::serial(keyring)]
#[serial_test::serial(clock)]
#[serial_test::serial]
async fn toolset_vs_direct_pair_admission_is_atomic_before_signing() {
    use std::sync::atomic::AtomicUsize;
    use std::sync::{Condvar, Mutex};
    use stellar_agent_core::profile::receipt::ReceiptStore;

    let run = Run::new_enforced("allow", "allow", &["propose-transaction", "sign-payment"]).await;
    run.grant(DESTINATIONS[0].0);
    run.oracle_control
        .transaction_unknown
        .store(true, Ordering::SeqCst);

    let a_args = Tool::Pay.prepare_args(&run.f);
    let a_prep = run.prepare_route(&a_args, true).await;
    assert_eq!(a_prep["ok"], true, "{a_prep}");
    let toolset_commit = run.commit_args(a_args, &a_prep);

    let mut b_args = Tool::Pay.prepare_args(&run.f);
    b_args["fee"] = "101".into();
    let b_prep = run.prepare_route(&b_args, false).await;
    assert_eq!(b_prep["ok"], true, "{b_prep}");
    let mut direct_commit = b_args;
    for field in ["envelope_xdr", "nonce", "expires_at_unix_ms"] {
        direct_commit.as_object_mut().unwrap().remove(field);
    }

    let arrivals = Arc::new(AtomicUsize::new(0));
    let gate = Arc::new((Mutex::new(0usize), Condvar::new()));
    let arrivals_hook = Arc::clone(&arrivals);
    let gate_hook = Arc::clone(&gate);
    run.control.on_request(move |method| {
        if method == "getHealth" {
            let n = arrivals_hook.fetch_add(1, Ordering::SeqCst) + 1;
            if n <= 2 {
                let (lock, cvar) = &*gate_hook;
                let mut count = lock.lock().unwrap();
                *count += 1;
                if *count >= 2 {
                    cvar.notify_all();
                } else {
                    let _ =
                        cvar.wait_timeout_while(count, std::time::Duration::from_secs(2), |c| {
                            *c < 2
                        });
                }
            }
        }
    });

    let (toolset_res, direct_res) = tokio::join!(
        run.commit_route(toolset_commit, true),
        run.commit_route(direct_commit, false),
    );
    let results = [toolset_res, direct_res];
    assert_eq!(
        run.f.seed_reads.load(Ordering::SeqCst),
        1,
        "toolset vs direct must admit only one signer: {results:?}"
    );
    assert_eq!(
        run.control.sent().len(),
        1,
        "toolset vs direct must send once: {results:?}"
    );
    let winners: Vec<_> = results.iter().filter(|r| r["ok"] == true).collect();
    let losers: Vec<_> = results.iter().filter(|r| r["ok"] == false).collect();
    assert_eq!(winners.len(), 1, "{results:?}");
    assert_eq!(losers.len(), 1, "{results:?}");
    let winner_hash = winners[0]["data"]["tx_hash"].as_str().unwrap();
    assert_eq!(
        losers[0]["error"]["code"], "submission.tx_already_submitted",
        "{results:?}"
    );
    assert_eq!(
        losers[0]["error"]["details"]["tx_hash"], winner_hash,
        "{results:?}"
    );
    assert!(losers[0]["error"]["details"].get("envelope_hash").is_none());
    assert!(
        losers[0]["error"]["details"]["recovery"]
            .get("earliest_retry_ms")
            .is_none()
    );
    assert_eq!(
        losers[0]["error"]["details"]["recovery"]["retry_time_unavailable"],
        "MissingBound"
    );
    let receipts = ReceiptStore::open(&run.f.server.profile_name_for_approval())
        .unwrap()
        .all()
        .unwrap();
    assert_eq!(receipts.len(), 1);
    assert_eq!(receipts[0].tx_hash, winner_hash);
}

/// Complete A-to-B counterexample through `stellar_toolset_invoke`: toolset
/// payment A succeeds on primary with nonconfirming oracle; direct B refuses
/// pre-sign; after restart toolset B2 refuses pre-sign; real agreeing
/// inclusion via `stellar_transaction_status` projects A and unlocks the pair
/// so fresh toolset payment B3 succeeds.
#[tokio::test]
#[serial_test::serial(keyring)]
#[serial_test::serial(clock)]
#[serial_test::serial]
async fn toolset_primary_success_sequence_counterexample() {
    use stellar_agent_core::profile::receipt::{ReceiptStatus, ReceiptStore};
    use stellar_agent_network::policy_state::{BusinessId, OperationState, OperationStatus};
    use stellar_xdr::WriteXdr as _;

    let clock = FrozenInstant::at(now_unix_ms().unwrap());
    let mut run = Run::with_policy_enforced(
        "allow",
        "allow",
        &["propose-transaction", "sign-payment"],
        |raw| {
            format!(
                "{raw}\n[[rules]]\nmatch = {{ tool = \"stellar_transaction_status\", chain = \"stellar:mainnet\" }}\ncriteria = []\ndecision = \"allow\"\n"
            )
        },
    )
    .await;
    run.grant(DESTINATIONS[0].0);
    run.oracle_control
        .transaction_unknown
        .store(true, Ordering::SeqCst);

    // 1. Submit A via toolset payment commit.
    let a_args = Tool::Pay.prepare_args(&run.f);
    let a_bid = BusinessId::parse(a_args["business_id"].as_str().unwrap()).unwrap();
    let a_prep = run.prepare_route(&a_args, true).await;
    assert_eq!(a_prep["ok"], true, "{a_prep}");
    let a_sent = run
        .commit_route(run.commit_args(a_args, &a_prep), true)
        .await;
    assert_eq!(a_sent["ok"], true, "{a_sent}");
    let a_tx_hash = a_sent["data"]["tx_hash"].as_str().unwrap().to_owned();
    let a_envelope = run.control.sent()[0].clone();
    let profile_name = run.f.server.profile_name_for_approval();
    let receipts = ReceiptStore::open(&profile_name).unwrap().all().unwrap();
    assert_eq!(receipts.len(), 1);
    assert_eq!(receipts[0].status, ReceiptStatus::Pending);
    assert_eq!(receipts[0].ledger, None);
    let a_max_time = receipts[0].max_time;

    // 2. Direct commit B on restarted server refuses pre-sign.
    run.restart();
    let mut b_args = Tool::Pay.prepare_args(&run.f);
    b_args["fee"] = "101".into();
    let b_prep = run.prepare_route(&b_args, false).await;
    assert_eq!(b_prep["ok"], true, "{b_prep}");
    let b_refused = run
        .commit_route(run.commit_args(b_args, &b_prep), false)
        .await;
    assert_eq!(
        b_refused["error"]["code"], "submission.tx_already_submitted",
        "{b_refused}"
    );
    assert_eq!(b_refused["error"]["details"]["tx_hash"], a_tx_hash);
    assert_eq!(run.f.seed_reads.load(Ordering::SeqCst), 1);

    // 3. Toolset commit B2 refuses pre-sign as well.
    let mut b2_args = Tool::Pay.prepare_args(&run.f);
    b2_args["fee"] = "102".into();
    let b2_prep = run.prepare_route(&b2_args, true).await;
    assert_eq!(b2_prep["ok"], true, "{b2_prep}");
    let b2_refused = run
        .commit_route(run.commit_args(b2_args, &b2_prep), true)
        .await;
    assert_eq!(
        b2_refused["error"]["code"], "submission.tx_already_submitted",
        "{b2_refused}"
    );
    assert_eq!(b2_refused["error"]["details"]["tx_hash"], a_tx_hash);
    assert_eq!(run.f.seed_reads.load(Ordering::SeqCst), 1);
    assert_eq!(run.control.sent().len(), 1);

    // 4. Real agreeing inclusion via stellar_transaction_status at due time projects A & frees pair.
    clock.set((a_max_time + 6) * 1_000);
    let result_xdr = stellar_xdr::TransactionResult {
        fee_charged: 100,
        result: stellar_xdr::TransactionResultResult::TxSuccess(Default::default()),
        ext: stellar_xdr::TransactionResultExt::V0,
    }
    .to_xdr_base64(stellar_xdr::Limits::none())
    .unwrap();
    let agreed = serde_json::json!({
        "status": "SUCCESS",
        "txHash": a_tx_hash,
        "ledger": 1005,
        "createdAt": (a_max_time - 5).to_string(),
        "envelopeXdr": a_envelope,
        "resultXdr": result_xdr,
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
                tx_hash: Some(a_tx_hash),
                business_id: None,
                retry_recovery: false,
            })
            .await
            .unwrap(),
    );
    assert_eq!(status["ok"], true, "{status}");
    assert_eq!(status["data"]["chain_status"], "SUCCESS", "{status}");
    assert_eq!(status["data"]["ledger"], 1005, "{status}");
    let projected = ReceiptStore::open(&profile_name).unwrap().all().unwrap();
    assert_eq!(projected[0].status, ReceiptStatus::Success);
    assert_eq!(projected[0].ledger, Some(1005));
    let op_after =
        OperationStatus::new(&run.f.server.window_store, run.f.server.security_profile())
            .view(&a_bid)
            .unwrap()
            .unwrap();
    assert_eq!(op_after.state, OperationState::Succeeded);

    // 5. Fresh toolset payment B3 now signs and sends!
    *run.control.transaction_override.lock().unwrap() = None;
    *run.oracle_control.transaction_override.lock().unwrap() = None;
    clock.set((a_max_time + 11) * 1_000);
    let mut b3_args = Tool::Pay.prepare_args(&run.f);
    b3_args["fee"] = "103".into();
    let b3_prep = run.prepare_route(&b3_args, true).await;
    assert_eq!(b3_prep["ok"], true, "{b3_prep}");
    let b3_ok = run
        .commit_route(run.commit_args(b3_args, &b3_prep), true)
        .await;
    assert_eq!(b3_ok["ok"], true, "{b3_ok}");
    assert_eq!(run.f.seed_reads.load(Ordering::SeqCst), 2);
    assert_eq!(run.control.sent().len(), 2);
}

#[tokio::test]
#[serial_test::serial(keyring, clock)]
#[serial_test::serial]
async fn pay_short_code_commits_by_business_id_against_the_mainnet_cap() {
    use stellar_agent_stablecoin::pins::USDC_MAINNET_ISSUER;
    let asset = format!("USDC:{USDC_MAINNET_ISSUER}");
    let run = Run::with_policy_enforced(
        "allow",
        "allow",
        &["propose-transaction", "sign-payment"],
        |raw| allow_issued(&raw, &asset),
    )
    .await;
    run.issued_entries("USDC", USDC_MAINNET_ISSUER);
    let mut args = Tool::Pay.prepare_args(&run.f);
    args["asset"] = "USDC".into();
    let prepared = run.prepare_route(&args, false).await;
    assert_eq!(prepared["ok"], true, "{prepared}");
    assert_eq!(
        prepared["data"]["simulation"]["operation"]["asset"]["issuer"],
        USDC_MAINNET_ISSUER
    );
    let committed = run.commit_route(args, false).await;
    assert_eq!(committed["ok"], true, "{committed}");
    assert_eq!(recorded_amount(&run, &asset), (10, 1));
}
