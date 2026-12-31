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

#[tokio::test]
#[serial_test::serial(clock)]
#[serial_test::serial]
async fn consent_references_follow_the_operation_despite_an_inbox_edit() {
    use super::super::super::revoke::tests::{Browser, Fixture, signed_fixture_with};
    use crate::common::protected_confirm::tests::canonical_consent_tests::staged_as;
    use stellar_agent_core::approval::{
        protected_fixtures::set_fixture_signer, witness::ApprovedKind,
    };
    use stellar_agent_network::policy_state::BusinessId;

    // Fill the longest accepted reference with markup.
    let reference = "<&>".repeat(21) + "!";
    assert!(BusinessId::parse(&format!("{reference}!")).is_err());
    let escaped = "&lt;&amp;&gt;".repeat(21) + "!";
    for signed in [false, true] {
        let (f, _files) = if signed {
            let (f, files) = signed_fixture_with(ApprovedKind::Payment, set_fixture_signer);
            (f, Some(files))
        } else {
            (
                Fixture::from_core(ProtectedConsentFixture::with_profile(
                    "revocation",
                    set_fixture_signer,
                )),
                None,
            )
        };
        let context = fixture_write_context(&f.core);
        let (listener, browser) =
            Browser::start_with_context(&f, signed, f.serving_context()).await;
        for (id, shown) in [
            ("invoice-1", "invoice-1"),
            (reference.as_str(), escaped.as_str()),
        ] {
            let (intent, summary, handle) =
                staged_as(&f.core, &context, 0, MemoFact::None, 0, id, 37);
            let entry = park_staged(&f.core, &context, &intent, &summary, &handle);
            f.clock.set(entry.created_at_unix_ms);
            let nonce = &entry.approval_nonce;
            let path = f.core.store_path();
            let mut inbox = std::fs::read_to_string(&path)
                .unwrap()
                .parse::<toml_edit::DocumentMut>()
                .unwrap();
            let pending = inbox["pending"]
                .as_array_of_tables_mut()
                .unwrap()
                .iter_mut()
                .find(|row| row["approval_nonce"].as_str() == Some(nonce))
                .unwrap();
            pending["reason"] = toml_edit::value("invoice-forged");
            std::fs::write(path, inbox.to_string()).unwrap();
            let page = browser.page(nonce).await;
            assert!(page.contains("<dt>Reason</dt><dd>invoice-forged</dd>"));
            assert!(page.contains(&format!("<dt>Reference from the agent</dt><dd>{shown}</dd>\n        <dt>Approval ID</dt><dd>{nonce}</dd>")), "{page}");
            assert_eq!(page.matches("<dt>Reference from the agent</dt>").count(), 1);
        }
        // The envelope entry needs no stored intent. Its page can still open.
        std::fs::write(f.store.path(), "unreadable").unwrap();
        let page = browser.page(&f.entry.approval_nonce).await;
        assert!(
            page.contains("<dt>Reference from the agent</dt><dd>could not be read</dd>"),
            "{page}"
        );
        assert!(!page.contains("id=\"revoke-btn\""));
        listener.shutdown().await;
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

#[tokio::test]
#[serial_test::serial(clock)]
#[serial_test::serial]
async fn invalidated_requests_agree_across_lists_and_statuses() {
    use super::super::super::revoke::tests::{Browser, island, signed_fixture_with};
    use super::super::super::status::tests::{dispatch, dispatch_raw, surfaces};
    use crate::common::protected_confirm::tests::canonical_consent_tests::staged_as;
    use serde_json::{Value, json};
    use stellar_agent_core::approval::{
        protected_fixtures::set_fixture_signer, witness::ApprovedKind,
    };
    use stellar_agent_mcp::server::{StellarTransactionStatusArgs, WalletServer};

    // Change the stored pin separately from the owner-signed enrollment.
    const REPLACEMENT: [u8; 32] = [9; 32];
    for (reason, label) in [
        ("policy_resigned", "Rules signed again"),
        ("enrolled_signer_mismatch", "Signer changed"),
    ] {
        let (mut f, _files) = signed_fixture_with(ApprovedKind::Payment, set_fixture_signer);
        let pin = f
            .core
            .current_policy()
            .protections()
            .unwrap()
            .approval_cert_spki_sha256
            .unwrap();
        let credential = stellar_agent_test_support::webauthn::fixture_authenticator();
        // The local server must start before the policy names a remote origin.
        f.core.sign_policy(&[&credential]);
        let local = Browser::start_with_context(&f, false, f.serving_context()).await;
        f.core.sign_signed_origin_policy(&[&credential], &pin);
        let context = fixture_write_context(&f.core);
        let name = context.profile_name();
        let mut server = WalletServer::new(f.core.profile().clone()).unwrap();
        server.set_policy_engine_for_test(std::sync::Arc::new(
            stellar_agent_core::policy::NoopPolicyEngine,
        ));
        let park = |core: &ProtectedConsentFixture, id: &str| {
            let (intent, summary, handle) = staged_as(core, &context, 0, MemoFact::None, 0, id, 37);
            let entry = park_staged(core, &context, &intent, &summary, &handle);
            f.clock.set(entry.created_at_unix_ms);
            (entry, intent)
        };
        let business = "waiting";
        let (waiting, _) = park(&f.core, business);
        let nonce = waiting.approval_nonce;
        let mut requests = vec![(business, nonce.as_str(), "pending")];
        let list = async || {
            let (code, result) = dispatch(name, &["approve", "list", "--output", "json"]).await;
            assert_eq!(code, 0, "{result}");
            result["data"].clone()
        };
        let transaction = async |business: &str| {
            let (code, result) = dispatch(
                name,
                &[
                    "tx",
                    "status",
                    "--business-id",
                    business,
                    "--output",
                    "json",
                ],
            )
            .await;
            assert_eq!(code, 0, "{result}");
            result["data"]["operation"].clone()
        };
        let row = |data: &Value, group: &str, id: &str| {
            data[group]
                .as_array()
                .unwrap()
                .iter()
                .find(|r| r["approval_nonce"] == id)
                .unwrap_or_else(|| panic!("missing {id} under {group}: {data}"))
                .clone()
        };
        let approved;
        let (fresh, revoked) = if reason == "policy_resigned" {
            let id = park(&f.core, "revoked").0.approval_nonce;
            let (code, response) = dispatch(name, &["approve", "revoke", "--id", &id]).await;
            assert_eq!(code, 0, "{response}");
            f.core.sign_signed_origin_policy(&[&credential], &pin);
            (Some(park(&f.core, "fresh").0.approval_nonce), Some(id))
        } else {
            let (entry, intent) = park(&f.core, "approved");
            let outcome = approve_directly(&f.serving_context(), &f.core, &entry, &intent, true);
            assert!(matches!(outcome, Outcome::Attested { .. }), "{outcome:?}");
            approved = entry.approval_nonce;
            requests.push(("approved", &approved, "attested"));
            f.core.set_signer_account(REPLACEMENT);
            assert!(
                row(&list().await, "pending", &nonce)
                    .get("invalidated_reason")
                    .is_none()
            );
            assert_eq!(
                transaction(business).await["approval"],
                json!({"id":nonce, "state":"pending"})
            );
            f.core.enroll_agent(REPLACEMENT);
            (None, None)
        };
        let before = std::fs::read(f.store.path()).unwrap();
        let listed = list().await;
        let resolved = row(&listed, "resolved", &nonce);
        assert_eq!(resolved["invalidated_reason"], reason);
        assert!(resolved.get("revoked").is_none());
        if let Some(id) = &fresh {
            assert!(
                row(&listed, "pending", id)
                    .get("invalidated_reason")
                    .is_none()
            );
        }
        let (code, table) = dispatch_raw(name, &["approve", "list", "--output", "table"]).await;
        assert_eq!(code, 0, "{table}");
        let line = table
            .split_once("Resolved\n")
            .unwrap()
            .1
            .lines()
            .find(|line| line.starts_with(&nonce))
            .unwrap();
        assert!(
            line.starts_with(&format!("{nonce}  {label}")) && !line.contains("expires in"),
            "{table}"
        );

        let remote = Browser::start_with_context(&f, true, f.serving_context()).await;
        for (listener, browser) in [local, remote] {
            let html = browser
                .request("GET", "/inbox")
                .send()
                .await
                .unwrap()
                .text()
                .await
                .unwrap();
            let page = island(&html, "pending-data");
            let poll: Value = browser
                .request("GET", "/pending.json")
                .send()
                .await
                .unwrap()
                .json()
                .await
                .unwrap();
            listener.shutdown().await;
            for data in [page, poll] {
                assert_eq!(row(&data, "settled", &nonce)["invalidated_reason"], reason);
                if let Some(id) = &fresh {
                    assert!(
                        row(&data, "pending", id)
                            .get("invalidated_reason")
                            .is_none()
                    );
                }
            }
        }

        for (business, nonce, state) in requests {
            let (rc, approval) = surfaces(name, &server, nonce).await;
            assert_eq!(rc, 0, "{approval}");
            assert_eq!(approval["data"]["state"], state);
            assert_eq!(approval["data"]["verification"]["valid"], false);
            assert_eq!(approval["data"]["verification"]["reason"], reason);

            let operation = transaction(business).await;
            assert_eq!(operation["state"], "awaiting_approval");
            assert_eq!(
                operation["approval"],
                json!({"id":nonce, "state":"invalidated", "reason":reason})
            );
            let result = server
                .call_stellar_transaction_status(StellarTransactionStatusArgs {
                    chain_id: f.core.profile().chain_id.to_string(),
                    tx_hash: None,
                    business_id: Some(business.into()),
                    retry_recovery: false,
                })
                .await
                .unwrap();
            let mcp: Value =
                serde_json::from_str(&result.content[0].as_text().unwrap().text).unwrap();
            assert_eq!(mcp["data"]["operation"], operation, "{mcp}");
        }
        assert_eq!(std::fs::read(f.store.path()).unwrap(), before);
        if let Some(id) = revoked {
            let expiry = waiting.expires_at_unix_ms;
            f.clock.set(expiry);
            let clock = stellar_agent_core::timefmt::test_clock::install(std::sync::Arc::new(
                stellar_agent_core::timefmt::MockClock::new(move || Ok(expiry)),
            ));
            let (code, expired) = dispatch(
                name,
                &["approve", "list", "--include-expired", "--output", "json"],
            )
            .await;
            assert_eq!(code, 0, "{expired}");
            let expired = row(&expired["data"], "pending", &nonce);
            assert_eq!(expired["expired"], true);
            assert!(expired.get("invalidated_reason").is_none());
            drop(clock);
            f.clock.set(waiting.created_at_unix_ms);
            std::fs::write(f.core.policy_path(), "invalid").unwrap();
            let unreadable = list().await;
            assert!(unreadable.get("revocations_checked").is_none());
            assert!(
                row(&unreadable, "pending", &nonce)
                    .get("invalidated_reason")
                    .is_none()
            );
            assert_eq!(
                transaction(business).await["approval"],
                json!({"id":nonce, "state":"pending"})
            );
            for result in [listed, unreadable] {
                let blocked = row(&result, "resolved", &id);
                assert_eq!(blocked["revoked"], true);
                assert!(blocked.get("invalidated_reason").is_none());
            }
        }
    }
}
