use super::*;
use crate::common::protected_confirm::tests::{
    canonical_consent_tests::{fixture_write_context, park_staged, staged},
    confirmation_fixture,
};
use stellar_agent_approval_ui::decision::{
    Decision, IntentLookup, Outcome, RequestIdentity, apply_decision,
};
use stellar_agent_core::approval::{
    ApprovalContext, ClassicIntent, MemoFact, PendingApproval, PendingApprovalStore,
    PresenceListener, approval_view_digest,
    issue_intent_presence, protected_fixtures::ProtectedConsentFixture,
    verify_presence,
};
use stellar_agent_network::policy_state::{ApprovalStatus, PersistedWindowStore, RowProvenance};

/// Approves `entry` through `decision` with a passkey, without a page.
fn approve_directly(
    decision: &DecisionContext,
    fixture: &ProtectedConsentFixture,
    entry: &PendingApproval,
    intent: &ClassicIntent,
    signed: bool,
) -> Outcome {
    let current = fixture.authority().load_current().unwrap();
    let binding = fixture.binding();
    let listener = stellar_agent_core::approval::ListenerIdentity::capture(current.policy()).ok();
    let origin = ProtectedConsentFixture::origin();
    let pending = issue_intent_presence(
        entry,
        &binding,
        current.policy(),
        if signed {
            PresenceListener::SignedOrigin(listener.as_ref().unwrap())
        } else {
            PresenceListener::Loopback(&origin)
        },
        Some(intent),
        stellar_agent_core::timefmt::now_unix_ms().unwrap(),
        std::time::Instant::now(),
    )
    .unwrap();
    let assertion = ProtectedConsentFixture::sign_issued(
        &stellar_agent_test_support::webauthn::fixture_authenticator(),
        &pending,
    );
    let presence = verify_presence(
        pending,
        ProtectedConsentFixture::input(&assertion),
        stellar_agent_core::timefmt::now_unix_ms().unwrap(),
        std::time::Instant::now(),
    )
    .unwrap();
    apply_decision(
        decision,
        Decision::Approve {
            nonce: entry.approval_nonce.clone(),
            shown_view_digest: Some(approval_view_digest(entry, &binding).unwrap()),
        },
        if signed {
            RequestIdentity::SignedOrigin(presence)
        } else {
            RequestIdentity::Presence(presence)
        },
    )
}

#[test]
#[serial_test::serial]
fn canonical_installed_provider_and_completion_use_authenticated_records() {
    for signed in [false, true] {
        for kind in 0..4 {
            let (mut fixture, context, _) =
                confirmation_fixture(&format!("canonical-serve-{signed}-{kind}"));
            let credential = stellar_agent_test_support::webauthn::fixture_authenticator();
            if signed {
                fixture.sign_signed_origin_policy(
                    &[&credential],
                    &stellar_agent_core::approval::protected_fixtures::SIGNED_CERT_SPKI_SHA256,
                );
            }
            let (intent, summary, handle) = staged(&fixture, &context, kind, MemoFact::None, 0);
            let entry = park_staged(&fixture, &context, &intent, &summary, &handle);
            let current = fixture.authority().load_current().unwrap();
            let lookup = crate::common::presence::StoredIntents::new(
                &fixture.store_path(),
                fixture.name(),
            );
            assert_eq!(
                lookup.lookup(&entry.approval_nonce, &current).unwrap(),
                Some(intent.clone()),
                "binary reads authenticated stored intent"
            );
            let (orphan, _) = fixture.intent_payment(120_000);
            PendingApprovalStore::open(fixture.store_path())
                .unwrap()
                .insert(orphan.clone(), orphan.created_at_unix_ms)
                .unwrap();
            assert_eq!(
                lookup
                    .lookup(&orphan.approval_nonce, &current)
                    .unwrap_err()
                    .code(),
                "approval.wrong_kind",
                "missing canonical record refuses"
            );
            let approval_context = ApprovalContext::from_profile(fixture.name(), fixture.profile());
            let stellar_agent_core::approval::OperatorRowSink::Writer(writer) =
                acquire_operator_row_sink(
                    fixture.profile(),
                    fixture.name(), WriterHold::Process)
                .unwrap()
            else {
                panic!("fixture writer")
            };
            let decision = install_durable_access(
                DecisionContext::new(
                    approval_context,
                    fixture.store_path(),
                    fixture.profile().attestation_key_id.clone(),
                    stellar_agent_core::profile::owner_key::OwnerKeyContext::for_profile(
                        fixture.name(),
                        fixture.profile(),
                    ),
                    stellar_agent_approval_ui::decision::shared_writer(writer),
                    None,
                )
                .with_presence_authority(fixture.authority()),
                fixture.name(),
                fixture.profile(),
            );
            let path = fixture.store_path();
            let lock = stellar_agent_core::policy::state_lock::window_lock_path(
                PersistedWindowStore::for_profile(fixture.name()).path(),
                &fixture.profile().policy_window_state_key_id,
            );
            let held = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
            let seen = held.clone();
            let observed =
                stellar_agent_core::policy::state_lock::lock_requests::observe(move |requested| {
                    if requested == lock && PendingApprovalStore::open(path.clone()).is_err() {
                        seen.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    }
                });
            let outcome = approve_directly(&decision, &fixture, &entry, &intent, signed);
            assert!(
                matches!(outcome, Outcome::Attested { .. }),
                "installed canonical completion: {outcome:?}"
            );
            drop(observed);
            assert_eq!(
                held.load(std::sync::atomic::Ordering::SeqCst),
                0,
                "installed completion releases inbox before window lock"
            );
            let record = ApprovalStatus::new(
                &PersistedWindowStore::for_profile(fixture.name()),
                fixture.profile(),
            )
            .find_by_operation(handle.id())
            .unwrap()
            .unwrap()
            .record;
            assert_eq!(record.subject, *intent.digest().as_bytes());
            assert_eq!(
                record.consent.unwrap().payload.unwrap().row_provenance,
                Some(RowProvenance::Written),
                "installed adapter commits written consent"
            );
        }
    }
}

/// How a request of [`closed_requests_say_so`] ends while its page is open.
#[derive(Debug, Clone, Copy, PartialEq)]
enum End {
    Rejected,
    Spent,
    SpentThenBlocked,
    Approved,
    Blocked,
    ApprovedThenBlocked,
}

/// Ends a canonical payment in every way while its page is open, then asks for the page, for a
/// challenge and for a block. No answer leaves a button, reopens the request or writes anything.
async fn closed_requests_say_so(signed: bool) {
    use super::super::super::revoke::{
        DurableRevocations,
        tests::{BLOCKED, Browser, Fixture, assert_blocked_page, island, signed_fixture_with},
    };
    use serde_json::{Value, json};
    use stellar_agent_approval_ui::decision::RevocationAccess;
    use stellar_agent_core::approval::{
        APPROVED_MESSAGE, ConsumedOutcome, Surface, witness::ApprovedKind,
    };
    // An intent names its source account by a G address.
    let source = |profile: &mut stellar_agent_core::profile::Profile| {
        profile.mcp_signer_default.account = stellar_strkey::ed25519::PublicKey([8; 32])
            .to_string()
            .to_string();
    };
    let closed =
        json!({"status": "already_resolved", "message": "This request is no longer open."});
    for end in [
        End::Rejected,
        End::Spent,
        End::SpentThenBlocked,
        End::Approved,
        End::Blocked,
        End::ApprovedThenBlocked,
    ] {
        let (f, _files) = if signed {
            let (f, files) = signed_fixture_with(ApprovedKind::Payment, source);
            (f, Some(files))
        } else {
            let core = ProtectedConsentFixture::with_profile("revocation", source);
            (Fixture::from_core(core), None)
        };
        let context = fixture_write_context(&f.core);
        let (intent, summary, handle) = staged(&f.core, &context, 0, MemoFact::None, 0);
        let entry = park_staged(&f.core, &context, &intent, &summary, &handle);
        let nonce = &entry.approval_nonce;
        // The fixture stopped the clock before this request.
        f.clock.set(entry.created_at_unix_ms);
        let context = f.serving_context();
        let access =
            DurableRevocations::new(f.core.name(), f.core.profile(), context.row_sink.clone());
        let (listener, browser) = Browser::start_with_context(&f, signed, context).await;
        let open = island(&browser.page(nonce).await, "presence-data");
        let csrf = open["csrf"].as_str().unwrap();
        let view = json!({"consent_view_digest": open["consent_view_digest"]});
        let post = async |action: &str, body: &Value| {
            let response = browser.action(nonce, csrf, action, body).send().await.unwrap();
            assert_eq!(response.status(), 200, "{end:?} {action}");
            response.json::<Value>().await.unwrap()
        };
        // The signed origin blocks only with an assertion. Its challenge is from before the end.
        let block = if signed {
            let options = post("challenge", &view).await;
            browser.signed_assertion(&options, 0, options["rp_id"].as_str().unwrap())
        } else {
            json!({})
        };

        let store = || PendingApprovalStore::open(f.core.store_path()).unwrap();
        if end == End::Rejected {
            let now = entry.created_at_unix_ms;
            assert!(store().reject(nonce, now, 300_000).unwrap());
        } else if end != End::Blocked {
            let outcome = approve_directly(&f.serving_context(), &f.core, &entry, &intent, signed);
            assert!(matches!(outcome, Outcome::Attested { .. }), "{outcome:?}");
        }
        if matches!(end, End::Spent | End::SpentThenBlocked) {
            let spent = store().record_sent_consumption(
                nonce,
                &"ab".repeat(32),
                ConsumedOutcome::Confirmed,
            );
            assert!(spent.unwrap());
        }
        if matches!(
            end,
            End::Blocked | End::SpentThenBlocked | End::ApprovedThenBlocked
        ) {
            RevocationAccess::revoke(&access, nonce, Surface::Cli, None).unwrap();
        }
        let written = || {
            [f.core.store_path(), f.core.audit_path()].map(|path| std::fs::read(path).unwrap())
        };
        let before = written();

        let html = browser.page(nonce).await;
        let shown = match end {
            End::Rejected => "This request was rejected.",
            End::Spent | End::SpentThenBlocked => "This approval was already spent",
            End::Approved => APPROVED_MESSAGE,
            End::Blocked | End::ApprovedThenBlocked => {
                assert_blocked_page(&html, nonce);
                BLOCKED
            }
        };
        assert!(html.contains(shown), "{end:?}: {html}");
        assert!(!html.contains("<button"), "{end:?}: {html}");
        let challenge = post("challenge", &view).await;
        let expected = match end {
            End::Blocked | End::ApprovedThenBlocked => {
                json!({"status": "revoked", "message": BLOCKED})
            }
            _ => closed.clone(),
        };
        assert_eq!(challenge, expected, "{end:?}");
        let blocked = post("revoke", &block).await;
        if end == End::Blocked {
            assert_eq!(blocked["view"]["state"], "revoked", "{blocked}");
            assert_eq!(blocked["message"], BLOCKED, "{blocked}");
        } else {
            assert_eq!(blocked, closed, "{end:?}");
        }
        assert!(written() == before, "{end:?} writes nothing");
        listener.shutdown().await;
    }
}

#[tokio::test]
#[serial_test::serial(clock)]
#[serial_test::serial]
async fn closed_requests_say_so_on_loopback() {
    closed_requests_say_so(false).await;
}

#[tokio::test]
#[serial_test::serial(clock)]
#[serial_test::serial]
async fn closed_requests_say_so_at_the_signed_origin() {
    closed_requests_say_so(true).await;
}
