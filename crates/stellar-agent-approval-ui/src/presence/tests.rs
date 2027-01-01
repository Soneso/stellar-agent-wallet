#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "synthetic consent assertions"
)]
use super::*;
use crate::decision::apply_decision;
use crate::tests::assert_busy_response;
use axum::{
    body::{Body, to_bytes},
    http::Request,
};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use stellar_agent_core::approval::{
    APPROVED_MESSAGE, fixtures, protected_fixtures::ProtectedConsentFixture,
};
use stellar_agent_test_support::webauthn::fixture_authenticator;
use tower::ServiceExt as _;

mod canonical_tests {
    include!("canonical_tests.rs");
}

struct Harness {
    fixture: ProtectedConsentFixture,
    entry: PendingApproval,
    state: Arc<PresenceState>,
    cookie: String,
    session: SessionState,
    consent: Arc<crate::tests::RecordingConsent>,
}

#[tokio::test]
#[serial_test::serial]
async fn inbox_challenge_prechecks_the_record_in_both_listeners() {
    use std::sync::atomic::Ordering;
    {
        let h = Harness::new();
        h.consent.missing_record.store(true, Ordering::SeqCst);
        let (status, body) = h
            .post("challenge", json!({"consent_view_digest": h.digest()}), "")
            .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(
            body["status"], "not_found",
            "loopback prechecks before issue: {body}"
        );
        assert!(body.get("challenge").is_none());
        h.consent.missing_record.store(false, Ordering::SeqCst);
        assert!(h.challenge().await.get("challenge").is_some());
    }
    {
        let h = SignedOrigin::new("signed-precheck");
        let page = h.page().await;
        h.consent.missing_record.store(true, Ordering::SeqCst);
        let (status, body) = h
            .post(
                "challenge",
                &json!({"consent_view_digest": page["consent_view_digest"]}),
            )
            .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(
            body["status"], "not_found",
            "signed origin prechecks before issue: {body}"
        );
        assert!(body.get("challenge").is_none());
        h.consent.missing_record.store(false, Ordering::SeqCst);
        assert!(h.challenge().await.get("challenge").is_some());
    }
}
impl Harness {
    fn new() -> Self {
        Self::named("presence")
    }
    fn named(name: &str) -> Self {
        Self::on_chain(name, stellar_agent_core::profile::caip2::Caip2::Mainnet)
    }
    fn on_chain(name: &str, chain: stellar_agent_core::profile::caip2::Caip2) -> Self {
        let fixture = ProtectedConsentFixture::on_chain(name, chain);
        let entry = fixture.payment(600_000);
        let mut store = PendingApprovalStore::open(fixture.store_path()).unwrap();
        store.insert(entry.clone(), now_ms().unwrap()).unwrap();
        drop(store);
        let consent = Arc::new(crate::tests::RecordingConsent::default());
        let ctx = Arc::new(Self::context_of(&fixture).with_consent_recording(consent.clone()));
        let token = OpaqueToken::generate();
        let hex = token.to_hex();
        let mut auth = AuthState::new(token, SessionPurpose::Inbox);
        let session = auth.exchange_bootstrap(&hex, Instant::now()).unwrap();
        let cookie = auth
            .set_cookie_value(&session)
            .split(';')
            .next()
            .unwrap()
            .to_owned();
        let state = PresenceState::inbox(
            Arc::new(Mutex::new(auth)),
            ctx,
            Arc::new(PageIdentity::neutral()),
            4100,
        )
        .unwrap();
        Self {
            fixture,
            entry,
            state,
            cookie,
            session,
            consent,
        }
    }
    /// The decision context of the fixture's mainnet inbox, with a consent
    /// recording that completes every value consent.
    fn context_of(fixture: &ProtectedConsentFixture) -> DecisionContext {
        DecisionContext::new(
            ApprovalContext::from_profile(fixture.name(), fixture.profile()),
            fixture.store_path(),
            fixture.profile().attestation_key_id.clone(),
            stellar_agent_core::profile::owner_key::OwnerKeyContext::for_profile(
                fixture.name(),
                fixture.profile(),
            ),
            crate::decision::shared_writer(Arc::new(Mutex::new(fixture.audit_writer()))),
            None,
        )
        .with_presence_authority(fixture.authority())
        .with_consent_recording(Arc::new(crate::tests::RecordingConsent::default()))
    }
    fn digest(&self) -> String {
        hex::encode(
            presence_consent_view_digest(
                &self.entry,
                &self.fixture.binding(),
                &self.fixture.current_policy(),
            )
            .unwrap(),
        )
    }
    async fn post(
        &self,
        action: &str,
        body: serde_json::Value,
        omit: &str,
    ) -> (StatusCode, serde_json::Value) {
        post_for(
            &self.state,
            (&self.session, &self.cookie),
            &self.entry.approval_nonce,
            action,
            body,
            omit,
        )
        .await
    }

    async fn challenge(&self) -> serde_json::Value {
        let (status, body) = self
            .post(
                "challenge",
                json!({"consent_view_digest": self.digest()}),
                "",
            )
            .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        body
    }
    fn signed(&self, options: &serde_json::Value, flags: u8) -> serde_json::Value {
        signed(options, &self.state.origin, flags)
    }
    fn replace_entry(&mut self, entry: PendingApproval) {
        let mut store = PendingApprovalStore::open(self.fixture.store_path()).unwrap();
        assert!(store.remove(&self.entry.approval_nonce).unwrap());
        store.insert(entry.clone(), now_ms().unwrap()).unwrap();
        self.entry = entry;
    }
    fn one_shot(&mut self) -> oneshot::Receiver<Result<VerifiedPresence, WalletError>> {
        self.one_shot_until(self.entry.expires_at_unix_ms)
    }
    /// Turns the listener into the ceremony of this entry, open until
    /// `expires_at` (unix ms), and returns its completion.
    fn one_shot_until(
        &mut self,
        expires_at: u64,
    ) -> oneshot::Receiver<Result<VerifiedPresence, WalletError>> {
        let (sender, receiver) = oneshot::channel();
        Arc::get_mut(&mut self.state).unwrap().mode = Mode::OneShot {
            business_id: None,
            intent: None,
            nonce: self.entry.approval_nonce.clone(),
            expires_at,
            completion: Mutex::new(Some(sender)),
        };
        receiver
    }
    fn decision(&self) -> Arc<DecisionContext> {
        match &self.state.mode {
            Mode::Inbox(context) => context.clone(),
            Mode::OneShot { .. } => unreachable!("an inbox harness"),
        }
    }
    fn no_consent(&self) {
        assert!(
            PendingApprovalStore::open(self.fixture.store_path())
                .unwrap()
                .get(&self.entry.approval_nonce)
                .unwrap()
                .attestation_blob_b64
                .is_none()
        );
    }
}
async fn post_for(
    state: &Arc<PresenceState>,
    (session, cookie): (&SessionState, &str),
    nonce: &str,
    action: &str,
    body: serde_json::Value,
    omit: &str,
) -> (StatusCode, serde_json::Value) {
    let mut request = Request::builder()
        .method("POST")
        .uri(format!("/approval/{nonce}/{action}"));
    for (key, value) in [
        ("host", "localhost:4100".to_owned()),
        ("origin", "http://localhost:4100".to_owned()),
        ("cookie", cookie.to_owned()),
        ("x-session-proof", session.session_proof.to_hex()),
        (
            "x-stellar-approval-csrf",
            compute_csrf(&session.csrf_key, nonce),
        ),
        ("content-type", "application/json".to_owned()),
    ] {
        if key != omit {
            let value = if key == "host" && omit == "hostile-host" {
                "hostile.example:4100".to_owned()
            } else {
                value
            };
            request = request.header(key, value);
        }
    }
    let router = layers(routes(state.clone()), "127.0.0.1:4100".parse().unwrap());
    let response = router
        .oneshot(request.body(Body::from(body.to_string())).unwrap())
        .await
        .unwrap();
    let status = response.status();
    let bytes = to_bytes(response.into_body(), 16384).await.unwrap();
    (status, serde_json::from_slice(&bytes).unwrap_or_default())
}
fn signed(options: &serde_json::Value, origin: &str, flags: u8) -> serde_json::Value {
    let challenge = URL_SAFE_NO_PAD
        .decode(options["challenge"].as_str().unwrap())
        .unwrap()
        .try_into()
        .unwrap();
    let assertion = fixture_authenticator().assert(challenge, origin, "localhost", flags, 1);
    json!({"request_id": options["request_id"], "credential_id_b64url": URL_SAFE_NO_PAD.encode(assertion.credential_id),
        "authenticator_data_b64url": URL_SAFE_NO_PAD.encode(assertion.authenticator_data), "client_data_json_b64url": URL_SAFE_NO_PAD.encode(assertion.client_data_json), "signature_der_b64url": URL_SAFE_NO_PAD.encode(assertion.signature_der)})
}

#[tokio::test]
#[serial_test::serial]
async fn mainnet_challenge_requires_session_csrf_and_proof() {
    let h = Harness::new();
    for (header, expected) in [
        ("cookie", 404),
        ("origin", 403),
        ("x-session-proof", 403),
        ("x-stellar-approval-csrf", 403),
        ("host", 421),
        ("hostile-host", 421),
    ] {
        let (status, _) = h
            .post(
                "challenge",
                json!({"consent_view_digest": h.digest()}),
                header,
            )
            .await;
        assert_eq!(status.as_u16(), expected, "{header}");
        assert!(h.state.challenges.lock().unwrap().is_empty());
    }
    let options = h.challenge().await;
    assert_eq!(options["rp_id"], "localhost");
    h.no_consent();
    for timeout in [
        crate::auth::SESSION_IDLE_TIMEOUT,
        crate::auth::SESSION_ABSOLUTE_TIMEOUT,
    ] {
        let h = Harness::new();
        {
            let mut auth = h.state.auth.lock().unwrap();
            let session = auth.session.as_mut().unwrap();
            session.created_at -= timeout;
            if timeout == crate::auth::SESSION_IDLE_TIMEOUT {
                session.last_activity_at -= timeout;
            }
        }
        for _ in 0..2 {
            let mut headers = HeaderMap::new();
            headers.insert("cookie", h.cookie.parse().unwrap());
            assert_eq!(
                require_session(&h.state.auth, &headers)
                    .err()
                    .unwrap()
                    .status(),
                StatusCode::NOT_FOUND
            );
            assert_eq!(
                h.post("challenge", json!({"consent_view_digest": h.digest()}), "")
                    .await
                    .0,
                StatusCode::NOT_FOUND
            );
        }
        assert!(h.state.challenges.lock().unwrap().is_empty());
        h.no_consent();
    }
}

#[tokio::test]
#[serial_test::serial]
async fn mainnet_challenge_refuses_a_changed_rendered_view() {
    for one_shot in [false, true] {
        for change in ["envelope", "created", "expiry", "policy", "malformed"] {
            let mut h = Harness::new();
            let completion = one_shot.then(|| h.one_shot());
            let rendered = detail(&h.state, &h.session, &h.entry.approval_nonce);
            let html = String::from_utf8(
                to_bytes(rendered.into_body(), 65536)
                    .await
                    .unwrap()
                    .to_vec(),
            )
            .unwrap();
            let data =
                crate::operator_enroll::test_support::island(&html, "presence-data").unwrap();
            let mut digest = data["consent_view_digest"].as_str().unwrap().to_owned();
            match change {
                "policy" => h.fixture.sign_policy(&[&fixture_authenticator()]),
                "malformed" => digest = "not-a-digest".to_owned(),
                _ => {
                    let mut entry = h.entry.clone();
                    match change {
                        "envelope" => {
                            entry.kind = stellar_agent_core::approval::fixtures::payment_pending(
                                stellar_agent_core::approval::protected_fixtures::ALLOWED_DESTINATION,
                                stellar_agent_core::approval::protected_fixtures::ALLOWED_DESTINATION,
                                "XLM",
                                20,
                                Some("replacement"),
                                100,
                                7,
                                process_uid_for_attestation().unwrap(),
                                600_000,
                            )
                            .kind;
                        }
                        "created" => entry.created_at_unix_ms -= 1,
                        "expiry" => entry.expires_at_unix_ms -= 1,
                        _ => unreachable!(),
                    }
                    h.replace_entry(entry);
                }
            }
            let (status, body) = h
                .post("challenge", json!({"consent_view_digest": digest}), "")
                .await;
            assert_eq!(status, StatusCode::CONFLICT, "{change} {body}");
            assert_eq!(body["error"], "approval.presence_changed", "{change}");
            assert!(h.state.challenges.lock().unwrap().is_empty());
            h.no_consent();
            let options = h.challenge().await;
            let (status, body) = h.post("assertion", h.signed(&options, 5), "").await;
            assert_eq!(status, StatusCode::OK, "{change} {body}");
            if let Some(completion) = completion {
                assert_eq!(
                    completion.await.unwrap().unwrap().approval_nonce(),
                    h.entry.approval_nonce
                );
                h.no_consent();
            }
        }
    }
}

#[tokio::test]
#[serial_test::serial]
async fn outstanding_challenges_stop_at_128_keys() {
    let h = Harness::new();
    let held = |count: usize| {
        let mut challenges = h.state.challenges.lock().unwrap();
        challenges.clear();
        for i in 0..count {
            let pending = issue_presence(
                &h.entry,
                &h.fixture.binding(),
                &h.fixture.current_policy(),
                &h.state.origin,
                now_ms().unwrap(),
                Instant::now(),
            )
            .unwrap();
            challenges.insert(
                (format!("session-{i}"), format!("nonce-{i}")),
                Challenge {
                    pending,
                    view_digest: h.digest(),
                },
            );
        }
    };
    let mint = || h.post("challenge", json!({"consent_view_digest": h.digest()}), "");
    held(127);
    assert_eq!(mint().await.0, StatusCode::OK);
    held(128);
    let (_, body) = mint().await;
    assert_eq!(body["error"], "approval.presence_unavailable", "{body}");
    assert_eq!(h.state.challenges.lock().unwrap().len(), 128);
}

#[tokio::test]
#[serial_test::serial]
async fn mainnet_assertion_challenge_is_single_use() {
    let h = Harness::new();
    let options = h.challenge().await;
    let bad = h.signed(&options, 1);
    assert_eq!(
        h.post("assertion", bad, "").await.1["error"],
        "approval.presence_invalid"
    );
    let valid = h.signed(&options, 5);
    assert_eq!(
        h.post("assertion", valid, "").await.1["error"],
        "approval.presence_consumed"
    );
    h.no_consent();
    let expired = issue_presence(
        &h.entry,
        &h.fixture.binding(),
        &h.fixture.current_policy(),
        &h.state.origin,
        now_ms().unwrap(),
        Instant::now() - std::time::Duration::from_secs(121),
    )
    .unwrap();
    let expired_options = serde_json::to_value(expired.options()).unwrap();
    h.state.challenges.lock().unwrap().insert(
        (
            h.session.session_id.to_hex(),
            h.entry.approval_nonce.clone(),
        ),
        Challenge {
            pending: expired,
            view_digest: h.digest(),
        },
    );
    assert_eq!(
        h.post("assertion", h.signed(&expired_options, 5), "")
            .await
            .1["error"],
        "approval.presence_expired"
    );
    let restarted = h.challenge().await;
    h.state.challenges.lock().unwrap().clear();
    assert_eq!(
        h.post("assertion", h.signed(&restarted, 5), "").await.1["error"],
        "approval.presence_consumed"
    );
    let replaced = h.challenge().await;
    let current = h.challenge().await;
    assert_eq!(
        h.post("assertion", h.signed(&replaced, 5), "").await.1["error"],
        "approval.presence_consumed"
    );
    assert_eq!(
        h.post("cancel", json!({"reason": "operator_cancel"}), "")
            .await
            .0,
        StatusCode::OK
    );
    assert_eq!(
        h.post("assertion", h.signed(&current, 5), "").await.1["error"],
        "approval.presence_consumed"
    );
    let options = h.challenge().await;
    let valid = h.signed(&options, 5);
    let (first, second) = tokio::join!(
        h.post("assertion", valid.clone(), ""),
        h.post("assertion", valid, "")
    );
    assert_eq!(
        [first.0, second.0]
            .iter()
            .filter(|&&s| s == StatusCode::OK)
            .count(),
        1
    );
    assert_eq!(
        std::fs::read_to_string(h.fixture.audit_path())
            .unwrap()
            .matches("approval_attested")
            .count(),
        1
    );
    drop(h);
    let h = Harness::new();
    let token = OpaqueToken::generate();
    let token_hex = token.to_hex();
    let mut auth = AuthState::new(token, SessionPurpose::Inbox);
    let second_session = auth.exchange_bootstrap(&token_hex, Instant::now()).unwrap();
    let second_cookie = auth
        .set_cookie_value(&second_session)
        .split(';')
        .next()
        .unwrap()
        .to_owned();
    let second = PresenceState::inbox(
        Arc::new(Mutex::new(auth)),
        h.decision(),
        h.state.identity.clone(),
        4100,
    )
    .unwrap();
    let first_options = h.challenge().await;
    let first_assertion = h.signed(&first_options, 5);
    assert_eq!(
        post_for(
            &second,
            (&second_session, &second_cookie),
            &h.entry.approval_nonce,
            "assertion",
            first_assertion.clone(),
            ""
        )
        .await
        .1["error"],
        "approval.presence_consumed"
    );
    let other = h.fixture.payment(600_000);
    assert_eq!(
        post_for(
            &h.state,
            (&h.session, &h.cookie),
            &other.approval_nonce,
            "assertion",
            first_assertion.clone(),
            ""
        )
        .await
        .1["error"],
        "approval.presence_consumed"
    );
    let (status, second_options) = post_for(
        &second,
        (&second_session, &second_cookie),
        &h.entry.approval_nonce,
        "challenge",
        json!({"consent_view_digest": h.digest()}),
        "",
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let (first, second) = tokio::join!(
        h.post("assertion", first_assertion, ""),
        post_for(
            &second,
            (&second_session, &second_cookie),
            &h.entry.approval_nonce,
            "assertion",
            h.signed(&second_options, 5),
            ""
        )
    );
    let mut answers = [&first.1["status"], &second.1["status"]].map(|status| status.as_str());
    answers.sort_unstable();
    assert_eq!(answers, [Some("already_resolved"), Some("attested")]);
    assert_eq!(
        std::fs::read_to_string(h.fixture.audit_path())
            .unwrap()
            .matches("approval_attested")
            .count(),
        1
    );
}

#[tokio::test]
#[serial_test::serial]
async fn mainnet_local_approve_route_requires_assertion() {
    let h = Harness::new();
    let outcome = apply_decision(
        &h.decision(),
        Decision::Approve {
            nonce: h.entry.approval_nonce.clone(),
            shown_view_digest: Some(approval_view_digest(&h.entry, &h.fixture.binding()).unwrap()),
        },
        RequestIdentity::Local,
    );
    assert!(matches!(
        outcome,
        crate::Outcome::PresenceRefused {
            code: "approval.presence_required",
            ..
        }
    ));
    h.no_consent();
    let router = layers(
        routes(h.state.clone()).route(
            "/approval/{nonce}/approve",
            post(stale_approve).with_state(h.state.clone()),
        ),
        "127.0.0.1:4100".parse().unwrap(),
    );
    let response = router
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(format!("/approval/{}/approve", h.entry.approval_nonce))
                .header("host", "localhost:4100")
                .header("origin", &h.state.origin)
                .header("cookie", &h.cookie)
                .header("x-session-proof", h.session.session_proof.to_hex())
                .header(
                    "x-stellar-approval-csrf",
                    compute_csrf(&h.session.csrf_key, &h.entry.approval_nonce),
                )
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    h.no_consent();
    let options = h.challenge().await;
    let (status, body) = h.post("assertion", h.signed(&options, 5), "").await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["status"], "attested");
    assert!(body.get("attestation").is_none(), "{body}");
    let store = PendingApprovalStore::open(h.fixture.store_path()).unwrap();
    let blob = store
        .get(&h.entry.approval_nonce)
        .unwrap()
        .decoded_attestation_blob()
        .unwrap();
    let stellar_agent_core::approval::ApprovalKind::PaymentSimulated {
        envelope_xdr_b64, ..
    } = &h.entry.kind
    else {
        unreachable!()
    };
    let expected = stellar_agent_core::approval::witness::ApprovalExpectation {
        kind: stellar_agent_core::approval::witness::ApprovedKind::Payment,
        subject: stellar_agent_core::approval::subject::approval_subject_classic(envelope_xdr_b64),
    };
    stellar_agent_core::approval::witness::verify_approval(
        &store,
        h.fixture.profile(),
        h.fixture.name(),
        &h.entry.approval_nonce,
        &blob,
        &expected,
        &h.fixture.current_policy(),
        now_ms().unwrap(),
    )
    .unwrap();
}

#[tokio::test]
#[serial_test::serial]
async fn mainnet_wait_releases_pending_lock() {
    let fixture = ProtectedConsentFixture::new("listener");
    let entry = fixture.payment(600_000);
    let mut store = PendingApprovalStore::open(fixture.store_path()).unwrap();
    store.insert(entry.clone(), now_ms().unwrap()).unwrap();
    drop(store);
    let mut handle = start_presence(PresenceConfig {
        business_id: None,
        intent: None,
        entry: entry.clone(),
        context: ApprovalContext::from_profile(fixture.name(), fixture.profile()),
        authority: fixture.authority(),
        store_path: fixture.store_path(),
        page_identity: PageIdentity::neutral(),
    })
    .await
    .unwrap();
    let client =
        test_support::PresenceClient::connect(handle.bootstrap_url(), &entry.approval_nonce)
            .await
            .unwrap();
    let options = client.challenge().await.unwrap().json();
    let mut store = PendingApprovalStore::open(fixture.store_path()).unwrap();
    let other = fixture.payment(600_000);
    store.insert(other.clone(), now_ms().unwrap()).unwrap();
    let mut replacement = entry.clone();
    replacement.expires_at_unix_ms -= 1;
    assert!(store.remove(&entry.approval_nonce).unwrap());
    store
        .insert(replacement.clone(), now_ms().unwrap())
        .unwrap();
    drop(store);
    let response = client
        .post("assertion", &signed(&options, &client.origin(), 5))
        .await
        .unwrap();
    assert_eq!(response.status, 409);
    assert_eq!(response.json()["error"], "approval.presence_changed");
    let store = PendingApprovalStore::open(fixture.store_path()).unwrap();
    assert_eq!(
        store.get(&entry.approval_nonce).unwrap().expires_at_unix_ms,
        replacement.expires_at_unix_ms
    );
    assert!(store.get(&other.approval_nonce).is_some());
    drop(store);
    client
        .post("cancel", &json!({"reason": "operator_cancel"}))
        .await
        .unwrap();
    assert_eq!(
        handle
            .await_presence(Instant::now() + std::time::Duration::from_secs(1))
            .await
            .unwrap_err()
            .code(),
        "approval.presence_canceled"
    );
    let tasks = handle.listener_tasks().unwrap();
    assert_eq!(tasks.len(), 2, "one listener task per bound family");
    assert!(tasks.iter().all(|task| !task.is_finished()));
    handle.shutdown().await.unwrap();
    assert!(tasks.iter().all(tokio::task::AbortHandle::is_finished));
    assert!(handle.listener_tasks().is_none());
    assert!(
        PendingApprovalStore::open(fixture.store_path())
            .unwrap()
            .get(&entry.approval_nonce)
            .unwrap()
            .attestation_blob_b64
            .is_none()
    );
}

#[tokio::test]
#[serial_test::serial]
async fn mainnet_policy_revocation_during_ceremony_refuses() {
    let mut fixture = ProtectedConsentFixture::new("listener-revocation");
    let entry = fixture.payment(600_000);
    let mut store = PendingApprovalStore::open(fixture.store_path()).unwrap();
    store.insert(entry.clone(), now_ms().unwrap()).unwrap();
    drop(store);
    let mut handle = start_presence(PresenceConfig {
        business_id: None,
        intent: None,
        entry: entry.clone(),
        context: ApprovalContext::from_profile(fixture.name(), fixture.profile()),
        authority: fixture.authority(),
        store_path: fixture.store_path(),
        page_identity: PageIdentity::neutral(),
    })
    .await
    .unwrap();
    let client =
        test_support::PresenceClient::connect(handle.bootstrap_url(), &entry.approval_nonce)
            .await
            .unwrap();
    let options = client.challenge().await.unwrap().json();
    let replacement = stellar_agent_test_support::webauthn::TestAuthenticator::from_seed(
        [0x33; 32],
        vec![0x77; 32],
    );
    fixture.sign_policy(&[&replacement]);
    let response = client
        .post("assertion", &signed(&options, &client.origin(), 5))
        .await
        .unwrap();
    assert_eq!(response.status, 409);
    assert_eq!(response.json()["error"], "approval.presence_changed");
    assert!(
        PendingApprovalStore::open(fixture.store_path())
            .unwrap()
            .get(&entry.approval_nonce)
            .unwrap()
            .mainnet_presence
            .is_none()
    );
    assert_eq!(
        client
            .post("cancel", &json!({"reason": "operator_cancel"}))
            .await
            .unwrap()
            .status,
        200
    );
    assert_eq!(
        handle
            .await_presence(Instant::now() + std::time::Duration::from_secs(1))
            .await
            .unwrap_err()
            .code(),
        "approval.presence_canceled"
    );
    handle.shutdown().await.unwrap();
}

#[tokio::test]
#[serial_test::serial]
async fn mainnet_x402_presence_binds_the_authoritative_intent() {
    use sha2::Digest as _;
    use stellar_xdr::{
        AccountId, ContractId, Hash, InvokeContractArgs, PublicKey, ScAddress, ScVal,
        SorobanAuthorizedFunction, SorobanAuthorizedInvocation, Uint256,
    };
    for home in [None, Some("merchant.example".to_owned())] {
        let account = |byte| {
            ScVal::Address(ScAddress::Account(AccountId(
                PublicKey::PublicKeyTypeEd25519(Uint256([byte; 32])),
            )))
        };
        let root = SorobanAuthorizedInvocation {
            function: SorobanAuthorizedFunction::ContractFn(InvokeContractArgs {
                contract_address: ScAddress::Contract(ContractId(Hash([3; 32]))),
                function_name: "transfer".try_into().unwrap(),
                args: vec![account(4), account(5), ScVal::from(10_i128)]
                    .try_into()
                    .unwrap(),
            }),
            sub_invocations: vec![].try_into().unwrap(),
        };
        let entry = PendingApproval::new_x402_pending(
            &sha2::Sha256::digest(
                stellar_agent_core::profile::caip2::MAINNET_PASSPHRASE.as_bytes(),
            )
            .into(),
            &root,
            home.clone(),
            process_uid_for_attestation().unwrap(),
            600_000,
        )
        .unwrap();
        for change in ["invocation", "home", "amount", "recipient"] {
            let mut h = Harness::new();
            h.replace_entry(entry.clone());
            let page = detail(&h.state, &h.session, &h.entry.approval_nonce);
            let html = String::from_utf8(to_bytes(page.into_body(), 65536).await.unwrap().to_vec())
                .unwrap();
            let stellar_agent_core::approval::ApprovalKind::X402Payment {
                intent_digest,
                payee,
                ..
            } = &h.entry.kind
            else {
                unreachable!()
            };
            assert!(html.contains(&hex::encode(intent_digest)));
            assert!(html.contains(payee));
            assert!(html.contains("<dt>Amount (token base units)</dt><dd>10</dd>"));
            if let Some(home) = &home {
                assert!(html.contains(home));
            }
            let options = h.challenge().await;
            let mut changed_root = root.clone();
            let SorobanAuthorizedFunction::ContractFn(function) = &mut changed_root.function else {
                unreachable!()
            };
            match change {
                "invocation" => {
                    function.contract_address = ScAddress::Contract(ContractId(Hash([9; 32])))
                }
                "amount" => {
                    function.args = vec![account(4), account(5), ScVal::from(11_i128)]
                        .try_into()
                        .unwrap()
                }
                "recipient" => {
                    function.args = vec![account(4), account(6), ScVal::from(10_i128)]
                        .try_into()
                        .unwrap()
                }
                _ => {}
            }
            let changed_home = if change == "home" {
                Some("changed.example".to_owned())
            } else {
                home.clone()
            };
            let mut replacement = PendingApproval::new_x402_pending(
                &sha2::Sha256::digest(
                    stellar_agent_core::profile::caip2::MAINNET_PASSPHRASE.as_bytes(),
                )
                .into(),
                &changed_root,
                changed_home,
                entry.process_uid.clone(),
                600_000,
            )
            .unwrap();
            replacement.approval_nonce = entry.approval_nonce.clone();
            replacement.created_at_unix_ms = entry.created_at_unix_ms;
            replacement.expires_at_unix_ms = entry.expires_at_unix_ms;
            h.replace_entry(replacement);
            let (status, body) = h.post("assertion", h.signed(&options, 5), "").await;
            assert_eq!(status, StatusCode::CONFLICT, "{change} {body}");
            assert_eq!(body["error"], "approval.presence_changed");
            h.no_consent();
            let options = h.challenge().await;
            let (status, body) = h.post("assertion", h.signed(&options, 5), "").await;
            assert_eq!(status, StatusCode::OK, "{change} {body}");
        }
        let fixture = ProtectedConsentFixture::new("listener-x402");
        let mut store = PendingApprovalStore::open(fixture.store_path()).unwrap();
        store.insert(entry.clone(), now_ms().unwrap()).unwrap();
        drop(store);
        let mut handle = start_presence(PresenceConfig {
            business_id: Some("invoice-x402".into()),
            intent: None,
            entry: entry.clone(),
            context: ApprovalContext::from_profile(fixture.name(), fixture.profile()),
            authority: fixture.authority(),
            store_path: fixture.store_path(),
            page_identity: PageIdentity::neutral(),
        })
        .await
        .unwrap();
        let client =
            test_support::PresenceClient::connect(handle.bootstrap_url(), &entry.approval_nonce)
                .await
                .unwrap();
        assert!(
            client
                .html()
                .contains("<dt>Reference from the agent</dt><dd>invoice-x402</dd>")
        );
        let options = client.challenge().await.unwrap().json();
        assert_eq!(
            client
                .post("assertion", &signed(&options, &client.origin(), 5))
                .await
                .unwrap()
                .status,
            200
        );
        let presence = handle
            .await_presence(Instant::now() + std::time::Duration::from_secs(1))
            .await
            .unwrap();
        assert_eq!(presence.approval_nonce(), entry.approval_nonce);
        handle.shutdown().await.unwrap();
    }
}

/// The page body of `response` as text.
async fn page_text(response: Response) -> (StatusCode, String) {
    let status = response.status();
    let bytes = to_bytes(response.into_body(), 262_144).await.unwrap();
    (status, String::from_utf8(bytes.to_vec()).unwrap())
}

/// A ceremony's bootstrap lands on the consent page of its one entry under
/// the consent storage key.
#[tokio::test]
#[serial_test::serial]
async fn one_shot_bootstrap_lands_on_the_consent_page() {
    let mut h = Harness::new();
    let token = OpaqueToken::generate();
    let token_hex = token.to_hex();
    Arc::get_mut(&mut h.state).unwrap().auth =
        Arc::new(Mutex::new(AuthState::new(token, SessionPurpose::Presence)));
    let _completion = h.one_shot();
    let destination = one_shot_destination(&h.entry.approval_nonce);
    let (status, html) =
        page_text(bootstrap(State((h.state.clone(), destination)), Path(token_hex)).await).await;
    assert_eq!(status, StatusCode::OK);
    let island =
        crate::operator_enroll::test_support::island(&html, "session-bootstrap-data").unwrap();
    assert_eq!(
        island["next"],
        format!("/approval/{}", h.entry.approval_nonce)
    );
    assert_eq!(
        island["storageKey"],
        "stellar-agent-mainnet-presence-session-proof"
    );
    assert_eq!(h.entry.approval_nonce.len(), 22);
}

/// A ceremony's cancel completes its command with the refusal of the
/// reason: the browser-unavailable reason with the browser-required
/// refusal, and any reason after the entry's deadline with expiry.
#[tokio::test]
#[serial_test::serial]
async fn one_shot_cancel_completes_with_the_reason_or_expiry() {
    for (reason, status, code) in [
        (
            "browser_unavailable",
            "browser_unavailable",
            "approval.presence_browser_required",
        ),
        ("operator_cancel", "canceled", "approval.presence_canceled"),
        (
            "authenticator_canceled",
            "canceled",
            "approval.presence_canceled",
        ),
    ] {
        let mut h = Harness::new();
        let completion = h.one_shot();
        let (http, body) = h.post("cancel", json!({"reason": reason}), "").await;
        assert_eq!(http, StatusCode::OK, "{reason} {body}");
        assert_eq!(body["status"], status, "{reason}");
        assert_eq!(
            completion.await.unwrap().unwrap_err().code(),
            code,
            "{reason}"
        );
        h.no_consent();
    }
    for reason in ["browser_unavailable", "operator_cancel"] {
        let mut h = Harness::new();
        let completion = h.one_shot_until(now_ms().unwrap() - 1);
        let (http, body) = h.post("cancel", json!({"reason": reason}), "").await;
        assert_eq!(http, StatusCode::CONFLICT, "{reason} {body}");
        assert_eq!(body["error"], "approval.presence_expired", "{reason}");
        assert_eq!(
            completion.await.unwrap().unwrap_err().code(),
            "approval.presence_expired",
            "{reason}"
        );
        h.no_consent();
    }
}

/// The ceremony listener starts only for the entry the store holds: a
/// presented entry whose consent view differs refuses with a changed entry,
/// a policy that cannot be verified with the policy refusal, an unreadable
/// store with the unavailable refusal, and a store another request holds with
/// the busy refusal.
#[tokio::test]
#[serial_test::serial]
async fn start_refusals_keep_their_codes() {
    let fixture = ProtectedConsentFixture::new("start-refusals");
    let entry = fixture.payment(600_000);
    let mut store = PendingApprovalStore::open(fixture.store_path()).unwrap();
    store.insert(entry.clone(), now_ms().unwrap()).unwrap();
    drop(store);
    let config = |entry: &PendingApproval, store_path: PathBuf| PresenceConfig {
        business_id: None,
        intent: None,
        entry: entry.clone(),
        context: ApprovalContext::from_profile(fixture.name(), fixture.profile()),
        authority: fixture.authority(),
        store_path,
        page_identity: PageIdentity::neutral(),
    };
    let refusal = |result: Result<PresenceHandle, ServeStartError>| match result {
        Err(ServeStartError::Presence(refusal)) => refusal,
        other => panic!("expected a presence refusal, got {other:?}"),
    };
    let mut presented = entry.clone();
    presented.expires_at_unix_ms -= 1;
    assert_eq!(
        refusal(start_presence(config(&presented, fixture.store_path())).await),
        PresenceStartRefusal::Changed
    );
    let mut other = entry.clone();
    other.approval_nonce = "BBBBBBBBBBBBBBBBBBBBBB".to_owned();
    assert_eq!(
        refusal(start_presence(config(&other, fixture.store_path())).await),
        PresenceStartRefusal::Changed
    );
    let error = refusal(start_presence(config(&entry, fixture.home().to_path_buf())).await);
    assert_eq!(error, PresenceStartRefusal::Unavailable);
    assert_eq!(error.failure().code(), "approval.presence_unavailable");
    let held = PendingApprovalStore::open(fixture.store_path()).unwrap();
    let error = refusal(start_presence(config(&entry, fixture.store_path())).await);
    assert_eq!(error, PresenceStartRefusal::PolicyBusy);
    assert_eq!(error.failure().code(), "approval.presence_policy_busy");
    drop(held);
    let policy = std::fs::read(fixture.policy_path()).unwrap();
    std::fs::write(fixture.policy_path(), b"version = 2\n").unwrap();
    let error = refusal(start_presence(config(&entry, fixture.store_path())).await);
    assert_eq!(error, PresenceStartRefusal::PolicyUnavailable);
    assert_eq!(
        ServeStartError::Presence(error).to_string(),
        error.failure().to_string()
    );
    assert_eq!(
        ServeStartError::Presence(error)
            .presence_failure()
            .unwrap()
            .code(),
        "approval.presence_policy_unavailable"
    );
    std::fs::write(fixture.policy_path(), policy).unwrap();
    let mut handle = start_presence(config(&entry, fixture.store_path()))
        .await
        .unwrap();
    handle.shutdown().await.unwrap();
}

/// Both listener tasks of a ceremony with a request that never ends have ended
/// when the shutdown reports its expired deadline.
#[tokio::test]
async fn presence_shutdown_ends_listeners_that_outlive_the_deadline() {
    let (server, _stream) = crate::tests::stalled_pair().await;
    let mut handle = PresenceHandle {
        bootstrap_url: String::new(),
        completion: None,
        server: Some(server),
    };
    let tasks = handle.listener_tasks().unwrap();
    tokio::time::pause();
    let error = handle.shutdown().await.unwrap_err();
    // Checked without yielding, so the shutdown itself waited for the end.
    assert!(tasks.iter().all(tokio::task::AbortHandle::is_finished));
    assert_eq!(error.code(), "approval.presence_unavailable");
}

#[tokio::test]
#[serial_test::serial]
async fn local_listener_admits_before_bind_on_both_chains() {
    use stellar_agent_core::profile::caip2::Caip2;
    for chain in [Caip2::Mainnet, Caip2::Testnet] {
        let h = Harness::on_chain("local-start", chain);
        for defect in ["context", "entry", "policy"] {
            let mut context = ApprovalContext::from_profile(h.fixture.name(), h.fixture.profile());
            let mut entry = h.entry.clone();
            if defect == "context" {
                context.chain_id = "stellar:foreign".into();
            }
            if defect == "entry" {
                entry.expires_at_unix_ms -= 1;
            }
            if defect == "policy" {
                std::fs::write(h.fixture.policy_path(), "version = 2\n").unwrap();
            }
            let calls = std::cell::Cell::new(0);
            let tokens = crate::auth::tokens_generated_on_this_thread();
            let error = start_presence_with(
                PresenceConfig {
                    business_id: None,
                    context,
                    entry,
                    intent: None,
                    authority: h.fixture.authority(),
                    store_path: h.fixture.store_path(),
                    page_identity: PageIdentity::neutral(),
                },
                || {
                    calls.set(calls.get() + 1);
                    LoopbackPair::bind(0)
                },
            )
            .await
            .unwrap_err();
            assert!(
                matches!(error, ServeStartError::Presence(_)),
                "{defect}: {error:?}"
            );
            assert_eq!(calls.get(), 0, "{defect}: refusal precedes bind");
            assert_eq!(crate::auth::tokens_generated_on_this_thread(), tokens);
        }
        drop(h.state);
        let occupied = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let (sender, _) = tokio::sync::mpsc::unbounded_channel();
        let config = crate::ServeConfig::new(
            occupied.local_addr().unwrap(),
            Harness::context_of(&h.fixture),
            sender,
            false,
        );
        let error = crate::start_serve(config).await.unwrap_err();
        assert!(
            matches!(
                error,
                ServeStartError::Presence(PresenceStartRefusal::PolicyUnavailable)
            ),
            "policy must precede occupied port: {error:?}"
        );
    }
}

async fn prebind_entry_case(defect: &str) {
    use stellar_agent_core::approval::{ConsumedOutcome, IntentBase};
    use stellar_agent_core::profile::caip2::Caip2;
    for chain in [Caip2::Mainnet, Caip2::Testnet] {
        let fixture = ProtectedConsentFixture::on_chain("prebind-entry", chain);
        let (mut entry, mut intent) = fixture.intent_payment(600_000);
        if matches!(defect, "rejected" | "consumed") {
            entry = fixture.payment(600_000);
        }
        if defect == "subject" {
            entry.subject_kind = stellar_agent_core::approval::subject::SubjectKind::EnvelopeText;
        }
        if matches!(defect, "chain" | "policy") {
            let base = intent.base();
            intent = ClassicIntent::new(
                IntentBase::new(
                    if defect == "chain" {
                        if chain == Caip2::Mainnet {
                            Caip2::Testnet
                        } else {
                            Caip2::Mainnet
                        }
                        .caip2_str()
                        .into()
                    } else {
                        base.chain_id().into()
                    },
                    base.source().into(),
                    if defect == "policy" {
                        [7; 32]
                    } else {
                        *base.policy_digest()
                    },
                    base.fee_bound_stroops(),
                    base.memo().clone(),
                )
                .unwrap(),
                intent.payload().clone(),
            )
            .unwrap();
        }
        let mut store = PendingApprovalStore::open(fixture.store_path()).unwrap();
        store
            .insert(entry.clone(), entry.created_at_unix_ms)
            .unwrap();
        if defect == "rejected" {
            store
                .reject(&entry.approval_nonce, entry.created_at_unix_ms, 600_000)
                .unwrap();
            entry = store.get(&entry.approval_nonce).unwrap().clone();
        }
        if defect == "consumed" {
            store
                .consume(
                    &entry.approval_nonce,
                    &"ab".repeat(32),
                    ConsumedOutcome::Confirmed,
                )
                .unwrap();
            entry = store.get(&entry.approval_nonce).unwrap().clone();
        }
        drop(store);
        let calls = std::cell::Cell::new(0);
        let tokens = crate::auth::tokens_generated_on_this_thread();
        let result = start_presence_with(
            PresenceConfig {
                business_id: None,
                context: ApprovalContext::from_profile(fixture.name(), fixture.profile()),
                entry,
                intent: (!matches!(defect, "missing-intent" | "rejected" | "consumed"))
                    .then_some(intent),
                authority: fixture.authority(),
                store_path: fixture.store_path(),
                page_identity: PageIdentity::neutral(),
            },
            || {
                calls.set(calls.get() + 1);
                LoopbackPair::bind(0)
            },
        )
        .await;
        assert!(
            matches!(
                result,
                Err(ServeStartError::Presence(PresenceStartRefusal::Changed))
            ),
            "{chain:?}/{defect}: {result:?}"
        );
        assert_eq!(calls.get(), 0, "{defect}: before bind");
        assert_eq!(crate::auth::tokens_generated_on_this_thread(), tokens);
    }
}

macro_rules! prebind_entry {
    ($name:ident, $defect:literal) => {
        #[tokio::test]
        #[serial_test::serial]
        async fn $name() {
            prebind_entry_case($defect).await;
        }
    };
}
prebind_entry!(prebind_subject, "subject");
prebind_entry!(prebind_missing_intent, "missing-intent");
prebind_entry!(prebind_chain, "chain");
prebind_entry!(prebind_policy, "policy");
prebind_entry!(prebind_rejected, "rejected");
prebind_entry!(prebind_consumed, "consumed");

#[test]
#[serial_test::serial]
fn prebind_live_entry_is_admitted() {
    use stellar_agent_core::profile::caip2::Caip2;
    for chain in [Caip2::Mainnet, Caip2::Testnet] {
        let fixture = ProtectedConsentFixture::on_chain("prebind-live", chain);
        for canonical in [false, true] {
            let (entry, intent) = if canonical {
                let (entry, intent) = fixture.intent_payment(600_000);
                (entry, Some(intent))
            } else {
                (fixture.payment(600_000), None)
            };
            let current = fixture.authority().load_current().unwrap();
            let mut store = PendingApprovalStore::open(fixture.store_path()).unwrap();
            store
                .insert(entry.clone(), entry.created_at_unix_ms)
                .unwrap();
            check_presented_entry(
                &ApprovalContext::from_profile(fixture.name(), fixture.profile()),
                &store,
                &current,
                &entry,
                intent.as_ref(),
            )
            .unwrap();
        }
    }
}

#[tokio::test]
#[serial_test::serial]
async fn protected_prebind_scope_refusals_do_not_call_binder() {
    use stellar_agent_core::profile::caip2::Caip2;
    for chain in [Caip2::Mainnet, Caip2::Testnet] {
        for defect in [
            "chain",
            "profile",
            "entry",
            "policy",
            "origin",
            "credentials",
            "busy",
        ] {
            let mut h = Harness::on_chain("prebind-scope", chain);
            let mut context = ApprovalContext::from_profile(h.fixture.name(), h.fixture.profile());
            let mut entry = h.entry.clone();
            let expected = match defect {
                "chain" => {
                    context.chain_id = "stellar:foreign".into();
                    PresenceStartRefusal::PolicyUnavailable
                }
                "profile" => {
                    context.profile_name = "foreign".into();
                    PresenceStartRefusal::PolicyUnavailable
                }
                "entry" => {
                    entry.expires_at_unix_ms -= 1;
                    PresenceStartRefusal::Changed
                }
                "policy" => {
                    std::fs::write(h.fixture.policy_path(), "version = 2\n").unwrap();
                    PresenceStartRefusal::PolicyUnavailable
                }
                "origin" => {
                    h.fixture
                        .sign_signed_origin_policy(&[&fixture_authenticator()], &[7; 32]);
                    PresenceStartRefusal::OriginSignedRemote
                }
                "credentials" => {
                    let body = h
                        .fixture
                        .policy_body(h.fixture.sequence() + 1, &[])
                        .replace("approval_credentials = [\n]\n", "");
                    h.fixture.write_signed(&body);
                    PresenceStartRefusal::PolicyUnavailable
                }
                _ => PresenceStartRefusal::PolicyBusy,
            };
            let writer = (defect == "busy").then(|| policy_writer(&h.fixture));
            drop(h.state);
            let calls = std::cell::Cell::new(0);
            let tokens = crate::auth::tokens_generated_on_this_thread();
            if defect != "entry" {
                let mut serving = Harness::context_of(&h.fixture);
                serving.context = context.clone();
                let (sender, _) = tokio::sync::mpsc::unbounded_channel();
                let result = crate::start_serve(crate::ServeConfig::new(
                    "127.0.0.1:0".parse().unwrap(),
                    serving,
                    sender,
                    false,
                ))
                .await;
                assert!(
                    matches!(result, Err(ServeStartError::Presence(found)) if found == expected),
                    "persistent {chain:?}/{defect}: {result:?}"
                );
                assert_eq!(crate::auth::tokens_generated_on_this_thread(), tokens);
            }
            let result = start_presence_with(
                PresenceConfig {
                    business_id: None,
                    context,
                    entry,
                    intent: None,
                    authority: h.fixture.authority(),
                    store_path: h.fixture.store_path(),
                    page_identity: PageIdentity::neutral(),
                },
                || {
                    calls.set(calls.get() + 1);
                    LoopbackPair::bind(0)
                },
            )
            .await;
            assert_eq!(
                calls.get(),
                0,
                "{chain:?}/{defect}: refusal must precede bind"
            );
            assert!(
                matches!(result, Err(ServeStartError::Presence(found)) if found == expected),
                "{chain:?}/{defect}: {result:?}"
            );
            assert_eq!(crate::auth::tokens_generated_on_this_thread(), tokens);
            drop(writer);
        }
        let fixture = ProtectedConsentFixture::on_chain("prebind-authority", chain);
        let mut context = Harness::context_of(&fixture);
        context.presence_authority = None;
        let (sender, _) = tokio::sync::mpsc::unbounded_channel();
        let tokens = crate::auth::tokens_generated_on_this_thread();
        let result = crate::start_serve(crate::ServeConfig::new(
            "127.0.0.1:0".parse().unwrap(),
            context,
            sender,
            false,
        ))
        .await;
        assert!(
            matches!(
                result,
                Err(ServeStartError::Presence(
                    PresenceStartRefusal::PolicyUnavailable
                ))
            ),
            "{result:?}"
        );
        assert_eq!(crate::auth::tokens_generated_on_this_thread(), tokens);
    }
}

#[tokio::test]
#[serial_test::serial]
async fn authenticated_local_revoke_discards_only_after_route_authorization() {
    let h = Harness::on_chain(
        "revoke-challenge",
        stellar_agent_core::profile::caip2::Caip2::Testnet,
    );
    h.challenge().await;
    let state = crate::ServeState {
        auth: h.state.auth.clone(),
        ctx: h.decision(),
        identity: h.state.identity.clone(),
        presence: Some(h.state.clone()),
        include_expired: false,
    };
    for omit in ["cookie", "csrf", "proof", ""] {
        let mut request = Request::builder()
            .method("POST")
            .uri(format!("/approval/{}/revoke", h.entry.approval_nonce))
            .header("host", "localhost:4100")
            .header("origin", "http://localhost:4100")
            .header("content-type", "application/json");
        if omit != "cookie" {
            request = request.header("cookie", &h.cookie);
        }
        if omit != "csrf" {
            request = request.header(
                "x-stellar-approval-csrf",
                compute_csrf(&h.session.csrf_key, &h.entry.approval_nonce),
            );
        }
        if omit != "proof" {
            request = request.header("x-session-proof", h.session.session_proof.to_hex());
        }
        let response = crate::build_router(state.clone(), "127.0.0.1:4100".parse().unwrap())
            .oneshot(request.body(Body::from("{}")).unwrap())
            .await
            .unwrap();
        if !omit.is_empty() {
            assert_eq!(
                response.status().as_u16(),
                if omit == "cookie" { 404 } else { 403 }
            );
            assert!(!h.state.challenges.lock().unwrap().is_empty(), "{omit}");
        } else {
            assert!(
                h.state.challenges.lock().unwrap().is_empty(),
                "authenticated revoke clears even when no durable adapter can revoke"
            );
        }
        h.no_consent();
    }
}

#[tokio::test]
#[serial_test::serial]
async fn retained_testnet_detail_suppresses_the_consent_blob() {
    let h = Harness::on_chain(
        "retained-detail",
        stellar_agent_core::profile::caip2::Caip2::Testnet,
    );
    let options = h.challenge().await;
    assert_eq!(
        h.post("assertion", h.signed(&options, 5), "").await.0,
        StatusCode::OK
    );
    let store = PendingApprovalStore::open(h.fixture.store_path()).unwrap();
    let blob = store
        .get(&h.entry.approval_nonce)
        .unwrap()
        .attestation_blob_b64
        .clone()
        .unwrap();
    drop(store);
    let mut encoded = serde_json::to_value(h.fixture.profile()).unwrap();
    encoded["protections"] = json!("standard");
    encoded["version"] = json!(2);
    let profile = serde_json::from_value(encoded).unwrap();
    stellar_agent_core::profile::loader::save(h.fixture.name(), &profile).unwrap();
    let original = h.decision();
    let context = DecisionContext::new(
        ApprovalContext::from_profile(h.fixture.name(), &profile),
        original.store_path.clone(),
        original.attestation_key_entry_ref.clone(),
        original.owner.clone(),
        original.row_sink.clone(),
        None,
    )
    .with_consent_recording(h.consent.clone());
    let state = crate::ServeState {
        auth: h.state.auth.clone(),
        ctx: Arc::new(context),
        identity: h.state.identity.clone(),
        presence: None,
        include_expired: false,
    };
    let before = std::fs::read(h.fixture.store_path()).unwrap();
    let request = Request::builder()
        .uri(format!("/approval/{}", h.entry.approval_nonce))
        .header("host", "localhost:4100")
        .header("cookie", &h.cookie)
        .body(Body::empty())
        .unwrap();
    let response = crate::build_router(state, "127.0.0.1:4100".parse().unwrap())
        .oneshot(request)
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let html = String::from_utf8(
        to_bytes(response.into_body(), 65536)
            .await
            .unwrap()
            .to_vec(),
    )
    .unwrap();
    assert!(
        !html.contains(&blob),
        "retained protected receipt must not be re-shown as ordinary consent"
    );
    assert_eq!(std::fs::read(h.fixture.store_path()).unwrap(), before);
}

#[tokio::test]
#[serial_test::serial]
async fn protected_testnet_local_http_authentication_parity() {
    let h = Harness::on_chain(
        "testnet-http",
        stellar_agent_core::profile::caip2::Caip2::Testnet,
    );
    let options = h.challenge().await;
    let state = crate::ServeState {
        auth: h.state.auth.clone(),
        ctx: h.decision(),
        identity: h.state.identity.clone(),
        presence: Some(h.state.clone()),
        include_expired: false,
    };
    for action in [
        "challenge",
        "assertion",
        "cancel",
        "approve",
        "reject",
        "revoke",
        "activity",
    ] {
        let nonce = if action == "activity" {
            crate::routes::SESSION_ACTIVITY_NONCE
        } else {
            &h.entry.approval_nonce
        };
        let uri = if action == "activity" {
            "/session/activity".to_owned()
        } else {
            format!("/approval/{nonce}/{action}")
        };
        // Header-only actions do not extract a request body. Parsed bodies retain their limit.
        let defects: &[&str] = if matches!(action, "challenge" | "assertion" | "cancel" | "approve")
        {
            &["cookie", "csrf", "proof", "host", "origin", "body"]
        } else {
            &["cookie", "csrf", "proof", "host", "origin"]
        };
        for &defect in defects {
            let mut request = Request::builder().method("POST").uri(&uri);
            for (key, value) in [
                (
                    "host",
                    if defect == "host" {
                        "wrong.example:4100".to_owned()
                    } else {
                        "localhost:4100".to_owned()
                    },
                ),
                (
                    "origin",
                    if defect == "origin" {
                        "http://wrong.example:4100".to_owned()
                    } else {
                        "http://localhost:4100".to_owned()
                    },
                ),
                (
                    "cookie",
                    if defect == "cookie" {
                        "wrong=invalid".to_owned()
                    } else {
                        h.cookie.clone()
                    },
                ),
                (
                    "x-session-proof",
                    if defect == "proof" {
                        "invalid".to_owned()
                    } else {
                        h.session.session_proof.to_hex()
                    },
                ),
                (
                    "x-stellar-approval-csrf",
                    if defect == "csrf" {
                        "invalid".to_owned()
                    } else {
                        compute_csrf(&h.session.csrf_key, nonce)
                    },
                ),
                ("content-type", "application/json".to_owned()),
            ] {
                request = request.header(key, value);
            }
            let body = if defect == "body" {
                "x".repeat(1_048_577)
            } else {
                "{}".to_owned()
            };
            let response = crate::build_router(state.clone(), "127.0.0.1:4100".parse().unwrap())
                .oneshot(request.body(Body::from(body)).unwrap())
                .await
                .unwrap();
            assert_eq!(
                response.status().as_u16(),
                match defect {
                    "cookie" => 404,
                    "host" => 421,
                    "body" => 413,
                    _ => 403,
                },
                "{action}/{defect}"
            );
            h.no_consent();
        }
    }
    let old = Request::builder()
        .method("POST")
        .uri(format!("/approval/{}/approve", h.entry.approval_nonce))
        .header("host", "localhost:4100")
        .header("origin", "http://localhost:4100")
        .header("cookie", &h.cookie)
        .header("x-session-proof", h.session.session_proof.to_hex())
        .header(
            "x-stellar-approval-csrf",
            compute_csrf(&h.session.csrf_key, &h.entry.approval_nonce),
        )
        .header("content-type", "application/json")
        .body(Body::from(
            json!({"view_digest": hex::encode(stellar_agent_core::approval::approval_view_digest(&h.entry, &h.fixture.binding()).unwrap())}).to_string(),
        ))
        .unwrap();
    let response = crate::build_router(state, "127.0.0.1:4100".parse().unwrap())
        .oneshot(old)
        .await
        .unwrap();
    let body: serde_json::Value =
        serde_json::from_slice(&to_bytes(response.into_body(), 65536).await.unwrap()).unwrap();
    assert_eq!(body["error"], "approval.presence_required", "{body}");
    for (header, expected) in [
        ("cookie", 404),
        ("origin", 403),
        ("host", 421),
        ("hostile-host", 421),
        ("x-stellar-approval-csrf", 403),
        ("x-session-proof", 403),
    ] {
        for route in ["challenge", "assertion", "cancel"] {
            let (status, _) = h.post(route, h.signed(&options, 5), header).await;
            assert_eq!(status.as_u16(), expected, "{route}/{header}");
            h.no_consent();
        }
    }
    let assertion = h.signed(&options, 5);
    let (status, body) = h.post("assertion", assertion.clone(), "").await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["status"], "attested");
    let store = PendingApprovalStore::open(h.fixture.store_path()).unwrap();
    let entry = store.get(&h.entry.approval_nonce).unwrap();
    assert_eq!(entry.attestation_version, 5);
    assert!(entry.mainnet_presence.is_some());
    assert_eq!(h.consent.calls().len(), 1);
    drop(store);
    assert_eq!(
        h.post("assertion", assertion, "").await.1["error"],
        "approval.presence_consumed"
    );
}

/// A competitor holding `[::1]` on the ceremony's port makes the start
/// refuse before any token exists: the pair binder runs with no token
/// generated, the refusal names an unavailable family, and no token is generated
/// after it.
#[tokio::test]
#[serial_test::serial]
async fn presence_refuses_when_ipv6_is_held_and_mints_no_token() {
    let fixture = ProtectedConsentFixture::new("pair-refusal");
    let entry = fixture.payment(600_000);
    let mut store = PendingApprovalStore::open(fixture.store_path()).unwrap();
    store.insert(entry.clone(), now_ms().unwrap()).unwrap();
    drop(store);
    let competitor = std::net::TcpListener::bind("[::1]:0").unwrap();
    let port = competitor.local_addr().unwrap().port();
    let before = crate::auth::tokens_generated_on_this_thread();
    let at_bind = Arc::new(Mutex::new(None));
    let record = Arc::clone(&at_bind);
    let result = start_presence_with(
        PresenceConfig {
            business_id: None,
            intent: None,
            entry: entry.clone(),
            context: ApprovalContext::from_profile(fixture.name(), fixture.profile()),
            authority: fixture.authority(),
            store_path: fixture.store_path(),
            page_identity: PageIdentity::neutral(),
        },
        move || {
            *record.lock().unwrap() = Some(crate::auth::tokens_generated_on_this_thread());
            LoopbackPair::bind(port)
        },
    )
    .await;
    let error = match result {
        Err(error) => error,
        Ok(_) => panic!("presence must refuse while [::1]:{port} is held"),
    };
    // IPv4 can be held by another test before the binder reaches our IPv6 socket.
    assert!(matches!(
        error.loopback_pair(),
        Some(PairBindError::PortUnavailable {
            port: refused,
            kind: std::io::ErrorKind::AddrInUse,
            ..
        }) if *refused == port
    ));
    assert!(error.presence_failure().is_none());
    assert_eq!(
        *at_bind.lock().unwrap(),
        Some(before),
        "the pair is bound before any token is generated"
    );
    assert_eq!(
        crate::auth::tokens_generated_on_this_thread(),
        before,
        "a refused start generates no token"
    );
    // The binder may refuse before acquiring any socket; rollback is tested in
    // loopback_pair with a connection queued while its listener is held.
}

/// The session the bootstrap opens over `127.0.0.1` is the session the
/// listener serves over `[::1]`: the challenge and the assertion sent there
/// complete the command's wait, and shutdown closes both addresses.
#[tokio::test]
#[serial_test::serial]
async fn presence_serves_one_session_on_both_families() {
    let fixture = ProtectedConsentFixture::new("pair-session");
    let entry = fixture.payment(600_000);
    let mut store = PendingApprovalStore::open(fixture.store_path()).unwrap();
    store.insert(entry.clone(), now_ms().unwrap()).unwrap();
    drop(store);
    let mut handle = start_presence(PresenceConfig {
        business_id: None,
        intent: None,
        entry: entry.clone(),
        context: ApprovalContext::from_profile(fixture.name(), fixture.profile()),
        authority: fixture.authority(),
        store_path: fixture.store_path(),
        page_identity: PageIdentity::neutral(),
    })
    .await
    .unwrap();
    let client =
        test_support::PresenceClient::connect(handle.bootstrap_url(), &entry.approval_nonce)
            .await
            .unwrap();
    let port: u16 = handle
        .bootstrap_url()
        .strip_prefix("http://localhost:")
        .and_then(|rest| rest.split('/').next())
        .unwrap()
        .parse()
        .unwrap();
    let ipv6 = SocketAddr::from((std::net::Ipv6Addr::LOCALHOST, port));
    let client = client.at(ipv6);
    let challenge = client.challenge().await.unwrap();
    assert_eq!(challenge.status, 200, "{}", challenge.body);
    let options = challenge.json();
    let response = client
        .post("assertion", &signed(&options, &client.origin(), 5))
        .await
        .unwrap();
    assert_eq!(response.status, 200, "{}", response.body);
    let presence = handle
        .await_presence(Instant::now() + std::time::Duration::from_secs(5))
        .await
        .unwrap();
    assert_eq!(presence.approval_nonce(), entry.approval_nonce);
    let tasks = handle.listener_tasks().unwrap();
    assert_eq!(tasks.len(), 2, "one listener task per bound family");
    handle.shutdown().await.unwrap();
    for task in tasks {
        assert!(task.is_finished(), "listener stopped after shutdown");
    }
}

/// Every presence refusal answers its code in one body shape with the
/// status of its kind, and a failure that is not one is a server error.
#[test]
fn refusal_statuses_follow_the_variant() {
    use stellar_agent_core::ApprovalFailure as F;
    for (failure, status) in [
        (F::PresenceRequired, StatusCode::FORBIDDEN),
        (F::PresenceInvalid, StatusCode::FORBIDDEN),
        (F::PresenceBrowserRequired, StatusCode::FORBIDDEN),
        (F::PresenceCanceled, StatusCode::FORBIDDEN),
        (F::PresenceRemoteUnsupported, StatusCode::FORBIDDEN),
        (F::ListenerPolicyStale, StatusCode::FORBIDDEN),
        (F::OriginSignedRemote, StatusCode::FORBIDDEN),
        (F::PresenceExpired, StatusCode::CONFLICT),
        (F::PresenceConsumed, StatusCode::CONFLICT),
        (F::PresenceChanged, StatusCode::CONFLICT),
        (
            F::PresencePolicyUnavailable,
            StatusCode::SERVICE_UNAVAILABLE,
        ),
        (F::PresencePolicyBusy, StatusCode::SERVICE_UNAVAILABLE),
        (F::PresenceUnavailable, StatusCode::SERVICE_UNAVAILABLE),
    ] {
        let code = failure.code();
        assert_eq!(refusal_status(&failure), status, "{code}");
        assert_eq!(refusal_status_of_code(code), status, "{code}");
        let crate::Outcome::PresenceRefused {
            code: refused,
            message,
        } = crate::decision::presence_refusal(&WalletError::Approval(failure)).unwrap()
        else {
            unreachable!()
        };
        assert_eq!(refused, code);
        let response = outcome_to_response(crate::Outcome::PresenceRefused {
            code: refused,
            message,
        });
        assert_eq!(response.status(), status, "{code}");
    }
    assert_eq!(
        refusal_status(&F::NotFound {
            detail: String::new()
        }),
        StatusCode::INTERNAL_SERVER_ERROR
    );
    assert_eq!(
        refusal_status_of_code("approval.not_found"),
        StatusCode::INTERNAL_SERVER_ERROR
    );
}

/// The consent page keeps the inbox detail route's entry outcomes: an
/// unknown entry is the not-found page with 404, and an expired, rejected
/// or spent entry is its detail card with its notice and no passkey
/// consent; the inbox still offers the reject the detail route offers.
/// Pending envelope pages show the approval deadline.
/// The one-shot ceremony points an expired request at a new one.
#[tokio::test]
#[serial_test::serial]
async fn mainnet_detail_keeps_entry_outcomes() {
    use stellar_agent_core::approval::ConsumedOutcome;
    for one_shot in [false, true] {
        let mode = if one_shot { "one-shot" } else { "inbox" };
        let mut h = Harness::new();
        let _completion = one_shot.then(|| h.one_shot());
        let (status, html) = page_text(detail(&h.state, &h.session, &h.entry.approval_nonce)).await;
        assert_eq!(status, StatusCode::OK, "{mode}");
        assert!(html.contains("presence-approve"), "{mode}");
        assert_eq!(
            html.matches(stellar_agent_loopback_http::brand::BRAND_STYLE)
                .count(),
            1
        );
        assert!(html.contains(". Approve by"), "{mode}");
        assert!(
            !html.contains("After approval, the action must run within"),
            "{mode}"
        );

        let missing = if one_shot {
            let mut store = PendingApprovalStore::open(h.fixture.store_path()).unwrap();
            assert!(store.remove(&h.entry.approval_nonce).unwrap());
            drop(store);
            h.entry.approval_nonce.clone()
        } else {
            "AAAAAAAAAAAAAAAAAAAAAA".to_owned()
        };
        let (status, html) = page_text(detail(&h.state, &h.session, &missing)).await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{mode}");
        assert!(html.contains("Approval not found"), "{mode} {html}");
        assert!(html.contains(TRUST_LINE_LOOPBACK), "{mode} {html}");

        for outcome in ["expired", "rejected", "consumed"] {
            let mut h = Harness::new();
            if outcome == "expired" {
                let entry = h.fixture.payment(1);
                let mut store = PendingApprovalStore::open(h.fixture.store_path()).unwrap();
                assert!(store.remove(&h.entry.approval_nonce).unwrap());
                store.insert(entry.clone(), now_ms().unwrap()).unwrap();
                drop(store);
                h.entry = entry;
                std::thread::sleep(std::time::Duration::from_millis(5));
            }
            let _completion = one_shot.then(|| h.one_shot());
            let mut store = PendingApprovalStore::open(h.fixture.store_path()).unwrap();
            match outcome {
                "rejected" => {
                    assert!(
                        store
                            .reject(&h.entry.approval_nonce, now_ms().unwrap(), 3_600_000)
                            .unwrap()
                    );
                }
                "consumed" => {
                    assert!(
                        store
                            .consume(
                                &h.entry.approval_nonce,
                                &"ab".repeat(32),
                                ConsumedOutcome::Confirmed
                            )
                            .unwrap()
                    );
                }
                _ => {}
            }
            drop(store);
            let (status, html) =
                page_text(detail(&h.state, &h.session, &h.entry.approval_nonce)).await;
            assert_eq!(status, StatusCode::OK, "{mode} {outcome} {html}");
            let notice = match outcome {
                "expired" if one_shot => {
                    "This request has expired. Restart the command for a new request."
                }
                "expired" => "This request has expired. It can only be rejected now.",
                "rejected" => "This request was rejected. Nothing was signed.",
                _ => "This approval was already spent on a submission.",
            };
            assert!(html.contains(notice), "{mode} {outcome}");
            assert_eq!(
                html.contains("only be rejected"),
                !one_shot && outcome == "expired",
                "{mode} {outcome}"
            );
            assert!(!html.contains("presence-approve"), "{mode} {outcome}");
            assert!(!html.contains("approve-btn"), "{mode} {outcome}");
            assert_eq!(
                html.contains("reject-btn"),
                !one_shot && outcome == "expired",
                "{mode} {outcome}"
            );
            h.no_consent();
        }
    }
}

/// The consent actions answer a settled or missing entry with the inbox
/// decision routes' entry outcomes, never with a presence refusal: an
/// unknown entry is not found, an expired one expired, and a rejected or
/// spent one already resolved, each with 200 and no challenge issued.
#[tokio::test]
#[serial_test::serial]
async fn mainnet_actions_keep_entry_outcomes() {
    use stellar_agent_core::approval::ConsumedOutcome;
    for one_shot in [false, true] {
        let mode = if one_shot { "one-shot" } else { "inbox" };
        for (outcome, status) in [
            ("missing", "not_found"),
            ("expired", "expired"),
            ("rejected", "already_resolved"),
            ("consumed", "already_resolved"),
        ] {
            let mut h = Harness::new();
            if outcome == "expired" {
                h.replace_entry(h.fixture.payment(1));
                std::thread::sleep(std::time::Duration::from_millis(5));
            }
            let _completion = one_shot.then(|| h.one_shot());
            let mut store = PendingApprovalStore::open(h.fixture.store_path()).unwrap();
            match outcome {
                "missing" => assert!(store.remove(&h.entry.approval_nonce).unwrap()),
                "rejected" => assert!(
                    store
                        .reject(&h.entry.approval_nonce, now_ms().unwrap(), 3_600_000)
                        .unwrap()
                ),
                "consumed" => assert!(
                    store
                        .consume(
                            &h.entry.approval_nonce,
                            &"ab".repeat(32),
                            ConsumedOutcome::Confirmed
                        )
                        .unwrap()
                ),
                _ => {}
            }
            drop(store);
            let (http, body) = h
                .post("challenge", json!({"consent_view_digest": h.digest()}), "")
                .await;
            assert_eq!(http, StatusCode::OK, "{mode} {outcome} {body}");
            assert_eq!(body["status"], status, "{mode} {outcome} {body}");
            assert!(body.get("challenge").is_none(), "{mode} {outcome}");
            if outcome == "missing" {
                assert!(
                    PendingApprovalStore::open(h.fixture.store_path())
                        .unwrap()
                        .get(&h.entry.approval_nonce)
                        .is_none(),
                    "{mode}"
                );
            } else {
                h.no_consent();
            }
        }
    }
}

/// A policy rotation while a decision waits on the attestation key refuses
/// the consent. The compare-only load after the waits admits the rotated
/// policy, a validly signed higher sequence. Core then compares that policy
/// with the one the presence was verified under, and the receipt names the
/// replaced policy; either mismatch answers
/// `approval.presence_policy_unavailable`, and nothing is recorded.
#[tokio::test]
#[serial_test::serial]
async fn mainnet_decision_rereads_the_policy_after_its_waits() {
    let mut h = Harness::new();
    let path = h.fixture.policy_path();
    let current = std::fs::read(&path).unwrap();
    h.fixture.sign_policy(&[&fixture_authenticator()]);
    let rotated = std::fs::read(&path).unwrap();
    std::fs::write(&path, &current).unwrap();
    let options = h.challenge().await;
    let assertion = h.signed(&options, 5);
    let fired = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let hook_fired = fired.clone();
    crate::decision::wait_hook::install(crate::decision::wait_hook::Wait::Key, move || {
        std::fs::write(&path, &rotated).unwrap();
        hook_fired.store(true, std::sync::atomic::Ordering::SeqCst);
    });
    let (status, body) = h.post("assertion", assertion, "").await;
    assert!(fired.load(std::sync::atomic::Ordering::SeqCst));
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{body}");
    assert_eq!(
        body["error"], "approval.presence_policy_unavailable",
        "{body}"
    );
    h.no_consent();
    assert!(
        PendingApprovalStore::open(h.fixture.store_path())
            .unwrap()
            .get(&h.entry.approval_nonce)
            .unwrap()
            .mainnet_presence
            .is_none()
    );
    assert!(
        !std::fs::read_to_string(h.fixture.audit_path())
            .unwrap_or_default()
            .contains("approval_attested")
    );
}

/// A mainnet inbox started on an ephemeral port issues challenges for the
/// origin of the port it bound: an assertion for that origin records the
/// consent, one for another port is refused.
#[tokio::test]
#[serial_test::serial]
async fn inbox_presence_origin_carries_the_bound_port() {
    let inbox = MainnetInbox::start("inbox-origin").await;
    let port = inbox.handle.local_addr().port();
    let client = inbox.client().await;
    assert_eq!(client.origin(), format!("http://localhost:{port}"));
    assert_eq!(client.data()["mode"], "inbox");
    let options = client.challenge().await.unwrap().json();
    let other = format!("http://localhost:{}", port.wrapping_add(1));
    let refused = client
        .post("assertion", &signed(&options, &other, 5))
        .await
        .unwrap();
    assert_eq!(refused.status, 403, "{}", refused.body);
    assert_eq!(refused.json()["error"], "approval.presence_invalid");
    assert!(inbox.entry().attestation_blob_b64.is_none());
    let options = client.challenge().await.unwrap().json();
    let accepted = client
        .post(
            "assertion",
            &signed(&options, &format!("http://localhost:{port}"), 5),
        )
        .await
        .unwrap();
    assert_eq!(accepted.status, 200, "{}", accepted.body);
    assert_eq!(accepted.json()["status"], "attested");
    assert!(inbox.entry().attestation_blob_b64.is_some());
    inbox.handle.shutdown().await.unwrap();
}

/// Rejecting on the mainnet inbox page rejects the entry and discards its
/// outstanding challenge, so an assertion over that challenge finds none,
/// and the rejection records no consent and no presence.
#[tokio::test]
#[serial_test::serial]
async fn mainnet_inbox_reject_discards_the_challenge() {
    let inbox = MainnetInbox::start("inbox-reject").await;
    let client = inbox.client().await;
    let options = client.challenge().await.unwrap().json();
    let rejected = client.post("reject", &json!({})).await.unwrap();
    assert_eq!(rejected.status, 200, "{}", rejected.body);
    assert_eq!(rejected.json()["status"], "rejected");
    let late = client
        .post("assertion", &signed(&options, &client.origin(), 5))
        .await
        .unwrap();
    assert_eq!(late.status, 409, "{}", late.body);
    assert_eq!(late.json()["error"], "approval.presence_consumed");
    let entry = inbox.entry();
    assert!(matches!(
        entry.kind,
        stellar_agent_core::approval::ApprovalKind::Rejected { .. }
    ));
    assert!(entry.attestation_blob_b64.is_none());
    assert!(entry.mainnet_presence.is_none());
    assert!(
        !std::fs::read_to_string(inbox.fixture.audit_path())
            .unwrap_or_default()
            .contains("approval_attested")
    );
    inbox.handle.shutdown().await.unwrap();
}

/// A mainnet inbox served by [`crate::start_serve`] on an ephemeral
/// loopback port over a fresh fixture with one pending payment.
struct MainnetInbox {
    fixture: ProtectedConsentFixture,
    nonce: String,
    handle: crate::ServeHandle,
}
impl MainnetInbox {
    async fn start(name: &str) -> Self {
        let fixture = ProtectedConsentFixture::new(name);
        let entry = fixture.payment(600_000);
        let mut store = PendingApprovalStore::open(fixture.store_path()).unwrap();
        store.insert(entry.clone(), now_ms().unwrap()).unwrap();
        drop(store);
        let (sender, _receiver) = tokio::sync::mpsc::unbounded_channel();
        let handle = crate::start_serve(crate::ServeConfig::new(
            "127.0.0.1:0".parse().unwrap(),
            Harness::context_of(&fixture),
            sender,
            false,
        ))
        .await
        .unwrap();
        Self {
            fixture,
            nonce: entry.approval_nonce,
            handle,
        }
    }
    /// A browser session that bootstrapped into the inbox and opened the
    /// entry's consent page.
    async fn client(&self) -> test_support::PresenceClient {
        test_support::PresenceClient::connect_inbox(&self.handle.bootstrap_url(), &self.nonce)
            .await
            .unwrap()
    }
    /// The stored entry.
    fn entry(&self) -> PendingApproval {
        PendingApprovalStore::open(self.fixture.store_path())
            .unwrap()
            .get(&self.nonce)
            .unwrap()
            .clone()
    }
}

/// A payment intent of `amount_stroops` to the fixture destination.
fn payment_intent(amount_stroops: &str) -> stellar_agent_core::approval::ClassicIntent {
    serde_json::from_value(json!({
        "base": {
            "chain_id": "stellar:mainnet",
            "source": "GAQAA5L65LSYH7CQ3VTJ7F3HHLGCL3DSLAR2Y47263D56MNNGHSQSTVY",
            "policy_digest": "11".repeat(32),
            "fee_bound_stroops": "300",
            "memo": "none",
        },
        "payload": {"pay": {
            "destination": stellar_agent_core::approval::protected_fixtures::ALLOWED_DESTINATION,
            "asset": "native",
            "amount_stroops": amount_stroops,
        }},
    }))
    .unwrap()
}

/// The intent consent view digest differs from the entry's; the consent
/// verifies only through the intent-aware path;
/// and the inbox handlers pass no intent and keep their legacy page.
#[tokio::test]
#[serial_test::serial]
async fn mainnet_page_binds_the_rendered_intent() {
    use stellar_agent_core::approval::{
        PresenceListener, issue_intent_presence, presence_intent_consent_view_digest,
    };
    let h = Harness::new();
    let nonce = h.entry.approval_nonce.clone();
    let policy = h.fixture.current_policy();
    let binding = h.fixture.binding();
    let intent = payment_intent("10");
    let digest = hex::encode(
        presence_intent_consent_view_digest(&h.entry, &binding, &policy, Some(&intent)).unwrap(),
    );
    assert_ne!(digest, h.digest());
    let (status, body) = h
        .post("challenge", json!({"consent_view_digest": digest}), "")
        .await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    assert_eq!(body["error"], "approval.presence_changed");
    assert!(h.state.challenges.lock().unwrap().is_empty());

    let (status, legacy) = page_text(detail(&h.state, &h.session, &nonce)).await;
    assert_eq!(status, StatusCode::OK);
    let legacy_island =
        crate::operator_enroll::test_support::island(&legacy, "presence-data").unwrap();
    assert_eq!(legacy_island["consent_view_digest"], h.digest());
    assert!(legacy.contains("Simulated seq num"));
    assert!(!legacy.contains("Fee cap per operation"));
    assert!(!legacy.contains("Total fee cap"));

    let pending = issue_intent_presence(
        &h.entry,
        &binding,
        &policy,
        PresenceListener::Loopback(&h.state.origin),
        Some(&intent),
        now_ms().unwrap(),
        Instant::now(),
    )
    .unwrap();
    let assertion = ProtectedConsentFixture::sign_issued(&fixture_authenticator(), &pending);
    let presence = verify_presence(
        pending,
        ProtectedConsentFixture::input(&assertion),
        now_ms().unwrap(),
        Instant::now(),
    )
    .unwrap();
    let outcome = apply_decision(
        &h.decision(),
        Decision::Approve {
            nonce,
            shown_view_digest: Some(approval_view_digest(&h.entry, &binding).unwrap()),
        },
        RequestIdentity::Presence(presence),
    );
    assert!(
        matches!(
            outcome,
            crate::Outcome::PresenceRefused {
                code: "approval.presence_invalid",
                ..
            }
        ),
        "{outcome:?}"
    );
    h.no_consent();
}

// ── Signed origin ───────────────────────────────────────────────────────────

use stellar_agent_core::approval::protected_fixtures::{
    SIGNED_CERT_SPKI_SHA256, SIGNED_ORIGIN, SIGNED_RP_ID,
};
use stellar_agent_loopback_http::signed_origin::{SignedHostLayer, SignedOriginLayer};
use test_support::{HttpsSession, HttpsSessionGate};

#[tokio::test]
#[serial_test::serial]
async fn protected_testnet_signed_callbacks_keep_action_assertions() {
    for action in ["reject", "revoke"] {
        let fixture = ProtectedConsentFixture::on_chain(
            "testnet-signed-action",
            stellar_agent_core::profile::caip2::Caip2::Testnet,
        );
        let so = SignedOrigin::with_fixture(
            fixture,
            Some(Arc::new(crate::tests::CountingRevocations::new())),
            |gate| gate,
        );
        let options = so.challenge().await;
        assert_ne!(so.post(action, &json!({})).await.0, StatusCode::OK);
        let assertion = SignedOrigin::signed(&options, 3);
        let (status, body) = so.post(action, &assertion).await;
        assert_eq!(status, StatusCode::OK, "{action}: {body}");
        if action == "reject" {
            assert_eq!(body["status"], "rejected");
        } else {
            assert_eq!(body["view"]["state"], "revoked");
        }
        assert!(so.rows("approval_attested").is_empty());
        assert_ne!(so.post(action, &assertion).await.0, StatusCode::OK);
    }
}

/// The `Host` a browser sends to [`SIGNED_ORIGIN`].
const SIGNED_AUTHORITY: &str = "approve.example.invalid:8443";

/// The inbox consent routes of a signed-origin listener over a fixture whose
/// policy signs [`SIGNED_ORIGIN`], behind the signed-origin layers, with one
/// pending payment and one HTTPS session.
struct SignedOrigin {
    fixture: ProtectedConsentFixture,
    entry: PendingApproval,
    context: Arc<DecisionContext>,
    router: Router,
    session: HttpsSession,
    consent: Arc<crate::tests::RecordingConsent>,
}

impl SignedOrigin {
    fn new(name: &str) -> Self {
        Self::with_revocation(name, None)
    }

    fn with_revocation(
        name: &str,
        access: Option<Arc<dyn crate::decision::RevocationAccess>>,
    ) -> Self {
        Self::with_gate(name, access, |gate| gate)
    }

    /// The inbox over the gate `wrap` makes of the session's gate.
    fn with_gate<G: ConsentSessionGate>(
        name: &str,
        access: Option<Arc<dyn crate::decision::RevocationAccess>>,
        wrap: impl FnOnce(HttpsSessionGate) -> G,
    ) -> Self {
        Self::with_fixture(ProtectedConsentFixture::new(name), access, wrap)
    }

    fn with_fixture<G: ConsentSessionGate>(
        mut fixture: ProtectedConsentFixture,
        access: Option<Arc<dyn crate::decision::RevocationAccess>>,
        wrap: impl FnOnce(HttpsSessionGate) -> G,
    ) -> Self {
        fixture.sign_signed_origin_policy(&[&fixture_authenticator()], &SIGNED_CERT_SPKI_SHA256);
        let entry = fixture.payment(600_000);
        let mut store = PendingApprovalStore::open(fixture.store_path()).unwrap();
        store.insert(entry.clone(), now_ms().unwrap()).unwrap();
        drop(store);
        let identity = ListenerIdentity::capture(&fixture.current_policy()).unwrap();
        let (gate, session) = HttpsSessionGate::open();
        let consent = Arc::new(crate::tests::RecordingConsent::default());
        let context = Harness::context_of(&fixture).with_consent_recording(consent.clone());
        let context = Arc::new(match access {
            Some(access) => context.with_revocation_access(access),
            None => context,
        });
        let (router, completion) = signed_origin_consent(
            SignedOriginMode::Inbox {
                context: context.clone(),
                page_identity: PageIdentity::neutral(),
            },
            identity,
            SIGNED_ORIGIN,
            Arc::new(wrap(gate)),
        )
        .unwrap()
        .into_parts();
        assert!(completion.is_none());
        let router = router
            .layer(SignedOriginLayer::new(SIGNED_ORIGIN))
            .layer(SignedHostLayer::new(SIGNED_ORIGIN));
        Self {
            fixture,
            entry,
            context,
            router,
            session,
            consent,
        }
    }

    fn nonce(&self) -> &str {
        &self.entry.approval_nonce
    }

    /// One request about the entry from this session's page.
    async fn send(&self, method: &str, path: &str, body: Option<&serde_json::Value>) -> Response {
        let mut request = Request::builder()
            .method(method)
            .uri(path)
            .header("host", SIGNED_AUTHORITY)
            .header("origin", SIGNED_ORIGIN)
            .header("content-type", "application/json");
        for (name, value) in self.session.headers(self.nonce()) {
            request = request.header(name, value);
        }
        let body = body.map_or_else(Body::empty, |body| Body::from(body.to_string()));
        self.router
            .clone()
            .oneshot(request.body(body).unwrap())
            .await
            .unwrap()
    }

    async fn post(
        &self,
        action: &str,
        body: &serde_json::Value,
    ) -> (StatusCode, serde_json::Value) {
        let response = self
            .send(
                "POST",
                &format!("/approval/{}/{action}", self.nonce()),
                Some(body),
            )
            .await;
        let status = response.status();
        let bytes = to_bytes(response.into_body(), 16384).await.unwrap();
        (status, serde_json::from_slice(&bytes).unwrap_or_default())
    }

    /// The island of the entry's consent page.
    async fn page(&self) -> serde_json::Value {
        let response = self
            .send("GET", &format!("/approval/{}", self.nonce()), None)
            .await;
        let (status, html) = page_text(response).await;
        assert_eq!(status, StatusCode::OK, "{html}");
        crate::operator_enroll::test_support::island(&html, "presence-data").unwrap()
    }

    /// A challenge for the page's consent view.
    async fn challenge(&self) -> serde_json::Value {
        let page = self.page().await;
        let (status, options) = self
            .post(
                "challenge",
                &json!({"consent_view_digest": page["consent_view_digest"]}),
            )
            .await;
        assert_eq!(status, StatusCode::OK, "{options}");
        options
    }

    /// The fixture credential's assertion over `options` at the signed
    /// origin and relying party.
    fn signed(options: &serde_json::Value, counter: u32) -> serde_json::Value {
        let challenge = URL_SAFE_NO_PAD
            .decode(options["challenge"].as_str().unwrap())
            .unwrap()
            .try_into()
            .unwrap();
        let assertion = fixture_authenticator().assert(
            challenge,
            SIGNED_ORIGIN,
            SIGNED_RP_ID,
            stellar_agent_test_support::webauthn::FLAG_UP
                | stellar_agent_test_support::webauthn::FLAG_UV,
            counter,
        );
        json!({"request_id": options["request_id"], "credential_id_b64url": URL_SAFE_NO_PAD.encode(assertion.credential_id),
            "authenticator_data_b64url": URL_SAFE_NO_PAD.encode(assertion.authenticator_data), "client_data_json_b64url": URL_SAFE_NO_PAD.encode(assertion.client_data_json), "signature_der_b64url": URL_SAFE_NO_PAD.encode(assertion.signature_der)})
    }

    fn stored(&self) -> PendingApproval {
        PendingApprovalStore::open(self.fixture.store_path())
            .unwrap()
            .get(self.nonce())
            .unwrap()
            .clone()
    }

    /// The rows of `kind` in the fixture's audit log.
    fn rows(&self, kind: &str) -> Vec<serde_json::Value> {
        std::fs::read_to_string(self.fixture.audit_path())
            .unwrap_or_default()
            .lines()
            .filter(|line| !line.trim().is_empty())
            .map(|line| serde_json::from_str::<serde_json::Value>(line).unwrap())
            .filter(|row| row["kind"] == kind)
            .collect()
    }
}

/// An attested entry shows no revocation control, although its durable
/// lookup reports a live, unconsented record.
#[tokio::test]
#[serial_test::serial]
async fn signed_revocation_control_requires_a_pending_entry() {
    let access = Arc::new(crate::tests::CountingRevocations::new());
    let so = SignedOrigin::with_revocation("revoke-attested", Some(access));
    let options = so.challenge().await;
    let (status, body) = so
        .post("assertion", &SignedOrigin::signed(&options, 1))
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert!(so.stored().attestation_blob_b64.is_some());
    let (status, page) = page_text(
        so.send("GET", &format!("/approval/{}", so.nonce()), None)
            .await,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{page}");
    for marker in [
        "id=\"revoke-btn\"",
        "id=\"revoke-data\"",
        "/static/revoke.js",
    ] {
        assert!(!page.contains(marker), "{marker}");
    }
}

#[tokio::test]
#[serial_test::serial]
async fn revocation_authentication_matrix() {
    use std::sync::atomic::Ordering;
    let access = Arc::new(crate::tests::CountingRevocations::new());
    let so = SignedOrigin::with_revocation("revoke-proof", Some(access.clone()));
    let (_, page) = page_text(
        so.send("GET", &format!("/approval/{}", so.nonce()), None)
            .await,
    )
    .await;
    for marker in [
        "id=\"revoke-btn\"",
        "id=\"revoke-data\"",
        "/static/revoke.js",
        "/static/revoke.css",
    ] {
        assert!(page.contains(marker), "{marker}");
    }
    for (path, content) in [
        ("/static/revoke.js", crate::web::REVOKE_JS),
        ("/static/revoke.css", crate::web::REVOKE_CSS),
    ] {
        let (status, body) = page_text(so.send("GET", path, None).await).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body.as_bytes(), content);
    }
    let before = std::fs::read(so.fixture.store_path()).unwrap();
    let initial = access.calls.load(Ordering::SeqCst);
    let (status, _) = so.post("revoke", &json!({})).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(access.calls.load(Ordering::SeqCst), initial);
    let options = so.challenge().await;
    let assertion = SignedOrigin::signed(&options, 1);
    let initial = access.calls.load(Ordering::SeqCst);
    let (status, body) = so.post("revoke", &assertion).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["view"]["state"], "revoked");
    assert_eq!(access.calls.load(Ordering::SeqCst), initial + 2);
    let (status, _) = so.post("revoke", &assertion).await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(access.calls.load(Ordering::SeqCst), initial + 2);
    assert_eq!(std::fs::read(so.fixture.store_path()).unwrap(), before);
    assert!(so.rows("approval_rejected_remote").is_empty());
    assert!(so.rows("approval_attested").is_empty());
}

/// The signed-origin inbox issues at the signed relying party and origin.
/// It records consent on the remote surface with a mainnet passkey approver
/// and a receipt naming the listener.
#[tokio::test]
#[serial_test::serial]
async fn signed_origin_consent_attributes_the_remote_surface() {
    let so = SignedOrigin::new("signed-surface");
    let page = so.page().await;
    assert_eq!(page["mode"], "inbox");
    assert_eq!(page["signed_origin"], true);
    let options = so.challenge().await;
    assert_eq!(options["rp_id"], SIGNED_RP_ID);
    let (status, body) = so
        .post("assertion", &SignedOrigin::signed(&options, 3))
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["status"], "attested");
    let entry = so.stored();
    assert!(entry.attestation_blob_b64.is_some());
    assert!(matches!(
        entry.attested_approver,
        Some(stellar_agent_core::approval::AttestedApprover::MainnetPasskey { .. })
    ));
    let receipt = entry.mainnet_presence.unwrap();
    assert_eq!(receipt.expected_origin(), SIGNED_ORIGIN);
    assert_eq!(
        receipt.cert_spki_sha256_hex(),
        Some(hex::encode(SIGNED_CERT_SPKI_SHA256).as_str())
    );
    let rows = so.rows("approval_attested");
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0]["origin"], "serve-remote");
    assert_eq!(rows[0]["mainnet_presence"]["rp_id"], SIGNED_RP_ID);
    assert_eq!(
        rows[0]["mainnet_presence"]["webauthn_origin"],
        SIGNED_ORIGIN
    );
}

/// A signed-origin ceremony completes for its selected entry without consent persistence.
#[tokio::test]
#[serial_test::serial]
async fn signed_origin_one_shot_completes_without_persisting_consent() {
    let mut so = SignedOrigin::new("signed-one-shot");
    let identity = ListenerIdentity::capture(&so.fixture.current_policy()).unwrap();
    let (gate, session) = HttpsSessionGate::open();
    let (router, completion) = signed_origin_consent(
        SignedOriginMode::OneShot(Box::new(PresenceConfig {
            business_id: None,
            intent: None,
            entry: so.entry.clone(),
            context: ApprovalContext::from_profile(so.fixture.name(), so.fixture.profile()),
            authority: so.fixture.authority(),
            store_path: so.fixture.store_path(),
            page_identity: PageIdentity::neutral(),
        })),
        identity,
        SIGNED_ORIGIN,
        Arc::new(gate),
    )
    .unwrap()
    .into_parts();
    so.router = router
        .layer(SignedOriginLayer::new(SIGNED_ORIGIN))
        .layer(SignedHostLayer::new(SIGNED_ORIGIN));
    so.session = session;
    let page = so.page().await;
    assert_eq!(page["mode"], "one_shot");
    assert_eq!(page["signed_origin"], true);
    let options = so.challenge().await;
    assert_eq!(options["rp_id"], SIGNED_RP_ID);
    let (status, body) = so
        .post("assertion", &SignedOrigin::signed(&options, 3))
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["status"], "presence_verified");
    assert_eq!(body["request_id"], options["request_id"]);
    let presence = completion
        .unwrap()
        .await_presence(Instant::now() + std::time::Duration::from_secs(1))
        .await
        .unwrap();
    assert_eq!(presence.approval_nonce(), so.nonce());
    assert_eq!(
        presence.request_id(),
        options["request_id"].as_str().unwrap()
    );
    assert!(so.stored().attestation_blob_b64.is_none());
    assert!(so.stored().mainnet_presence.is_none());
    assert!(so.rows("approval_attested").is_empty());
    assert!(so.rows("approval_rejected_remote").is_empty());
}

/// A command ceremony whose signed listener was admitted under an earlier policy
/// refuses to start as a stale listener, which tells the owner to restart it.
#[tokio::test]
#[serial_test::serial]
async fn signed_origin_one_shot_start_reports_a_stale_listener() {
    let mut so = SignedOrigin::new("signed-one-shot-stale");
    let identity = ListenerIdentity::capture(&so.fixture.current_policy()).unwrap();
    so.fixture
        .sign_signed_origin_policy(&[&fixture_authenticator()], &[0xcd; 32]);
    let Err(error) = signed_origin_consent(
        SignedOriginMode::OneShot(Box::new(PresenceConfig {
            business_id: None,
            intent: None,
            entry: so.entry.clone(),
            context: ApprovalContext::from_profile(so.fixture.name(), so.fixture.profile()),
            authority: so.fixture.authority(),
            store_path: so.fixture.store_path(),
            page_identity: PageIdentity::neutral(),
        })),
        identity,
        SIGNED_ORIGIN,
        Arc::new(HttpsSessionGate::open().0),
    ) else {
        panic!("the ceremony started under a stale policy");
    };
    assert_eq!(
        error.presence_failure().map(|failure| failure.code()),
        Some("approval.listener_policy_stale")
    );
}

/// A policy signed again with another pin for the same origin, before a
/// fresh challenge, refuses the challenge as stale and mints nothing.
#[tokio::test]
#[serial_test::serial]
async fn signed_origin_resign_before_challenge_refuses_stale_listener() {
    let mut so = SignedOrigin::new("signed-stale");
    so.fixture
        .sign_signed_origin_policy(&[&fixture_authenticator()], &[0xcd; 32]);
    let page = so.page().await;
    assert_eq!(page["signed_origin"], true);
    let (status, body) = so
        .post(
            "challenge",
            &json!({"consent_view_digest": page["consent_view_digest"]}),
        )
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    assert_eq!(body["error"], "approval.listener_policy_stale");
    assert_eq!(
        body["message"],
        "The approval listener serves an earlier owner-signed protected policy; restart it under the current policy."
    );
    assert!(body.get("challenge").is_none());
    let (status, body) = so
        .post(
            "assertion",
            &json!({"request_id": "00000000-0000-4000-8000-000000000000", "credential_id_b64url": "AA",
                "authenticator_data_b64url": "AA", "client_data_json_b64url": "AA", "signature_der_b64url": "AA"}),
        )
        .await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    assert_eq!(body["error"], "approval.presence_consumed");
    assert!(so.stored().attestation_blob_b64.is_none());
    assert!(so.rows("approval_attested").is_empty());
}

/// Under a policy that names an approval origin, the local inbox and the
/// command ceremony refuse to start. A loopback challenge after a policy
/// re-sign also refuses. Each refusal carries `approval.origin_signed_remote`
/// and its message.
#[tokio::test]
#[serial_test::serial]
async fn local_inbox_refuses_consent_under_signed_origin() {
    const MESSAGE: &str =
        "The owner-signed policy serves protected consent at its approval origin; approve there.";
    {
        let mut fixture = ProtectedConsentFixture::new("local-refusal-start");
        let entry = fixture.payment(600_000);
        let mut store = PendingApprovalStore::open(fixture.store_path()).unwrap();
        store.insert(entry.clone(), now_ms().unwrap()).unwrap();
        drop(store);
        fixture.sign_signed_origin_policy(&[&fixture_authenticator()], &SIGNED_CERT_SPKI_SHA256);

        let start = crate::start_serve(crate::ServeConfig::new(
            "127.0.0.1:0".parse().unwrap(),
            Harness::context_of(&fixture),
            tokio::sync::mpsc::unbounded_channel().0,
            false,
        ))
        .await;
        let Err(error) = start else {
            panic!("the local inbox started under a signed origin");
        };
        assert_eq!(
            error.presence_failure().map(|failure| failure.code()),
            Some("approval.origin_signed_remote")
        );
        assert_eq!(error.to_string(), MESSAGE);

        let start = start_presence(PresenceConfig {
            business_id: None,
            intent: None,
            entry: entry.clone(),
            context: ApprovalContext::from_profile(fixture.name(), fixture.profile()),
            authority: fixture.authority(),
            store_path: fixture.store_path(),
            page_identity: PageIdentity::neutral(),
        })
        .await;
        let Err(ServeStartError::Presence(refusal)) = start else {
            panic!("the command ceremony started under a signed origin");
        };
        assert_eq!(refusal, PresenceStartRefusal::OriginSignedRemote);
        assert_eq!(refusal.failure().code(), "approval.origin_signed_remote");
        assert_eq!(refusal.failure().to_string(), MESSAGE);
        assert_eq!(refusal_status(&refusal.failure()), StatusCode::FORBIDDEN);
        assert!(
            PendingApprovalStore::open(fixture.store_path())
                .unwrap()
                .get(&entry.approval_nonce)
                .unwrap()
                .attestation_blob_b64
                .is_none()
        );
    }

    let mut h = Harness::named("local-refusal");
    assert_eq!(h.challenge().await["rp_id"], "localhost");
    h.fixture
        .sign_signed_origin_policy(&[&fixture_authenticator()], &SIGNED_CERT_SPKI_SHA256);
    h.state.challenges.lock().unwrap().clear();
    let (status, body) = h
        .post("challenge", json!({"consent_view_digest": h.digest()}), "")
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    assert_eq!(body["error"], "approval.origin_signed_remote");
    assert_eq!(body["message"], MESSAGE);
    assert!(h.state.challenges.lock().unwrap().is_empty());
    let (status, page) = page_text(detail(&h.state, &h.session, &h.entry.approval_nonce)).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{page}");
    assert!(page.contains("approval.origin_signed_remote"), "{page}");
    h.no_consent();
}

/// A signed presence for another nonce refuses direct rejection and leaves both entries pending.
#[test]
#[serial_test::serial]
fn signed_origin_reject_nonce_mismatch_is_binding_mismatch() {
    let so = SignedOrigin::new("signed-reject-nonce");
    let other = so.fixture.payment(600_000);
    assert_ne!(other.approval_nonce, so.nonce());
    let mut store = PendingApprovalStore::open(so.fixture.store_path()).unwrap();
    store.insert(other.clone(), now_ms().unwrap()).unwrap();
    drop(store);
    let policy = so.fixture.current_policy();
    let identity = ListenerIdentity::capture(&policy).unwrap();
    let pending = issue_intent_presence(
        &other,
        &so.fixture.binding(),
        &policy,
        PresenceListener::SignedOrigin(&identity),
        None,
        now_ms().unwrap(),
        Instant::now(),
    )
    .unwrap();
    let assertion = ProtectedConsentFixture::sign_issued(&fixture_authenticator(), &pending);
    let presence = verify_presence(
        pending,
        ProtectedConsentFixture::input(&assertion),
        now_ms().unwrap(),
        Instant::now(),
    )
    .unwrap();
    assert_eq!(
        apply_decision(
            &so.context,
            Decision::Reject {
                nonce: so.nonce().to_owned(),
            },
            RequestIdentity::SignedOrigin(presence),
        ),
        crate::Outcome::BindingMismatch
    );
    let store = PendingApprovalStore::open(so.fixture.store_path()).unwrap();
    for expected in [&so.entry, &other] {
        let entry = store.get(&expected.approval_nonce).unwrap();
        assert_eq!(entry.kind, expected.kind);
        assert!(entry.attestation_blob_b64.is_none());
        assert!(entry.mainnet_presence.is_none());
    }
    assert!(so.rows("approval_rejected").is_empty());
    assert!(so.rows("approval_rejected_remote").is_empty());
    assert!(so.rows("approval_attested").is_empty());
}

/// A payment whose stored summary destination fails its checksum stays
/// rejectable and revocable on the signed-origin inbox: the challenge mints,
/// the action applies, and a neighbouring entry stays unchanged.
#[tokio::test]
#[serial_test::serial]
async fn signed_origin_bad_destination_remains_rejectable() {
    use std::sync::atomic::Ordering;
    for action in ["reject", "revoke"] {
        let access = Arc::new(crate::tests::CountingRevocations::new());
        let so = SignedOrigin::with_revocation(
            &format!("signed-bad-destination-{action}"),
            Some(access.clone()),
        );
        let neighbour = so.fixture.payment(600_000);
        let mut store = PendingApprovalStore::open(so.fixture.store_path()).unwrap();
        store.insert(neighbour.clone(), now_ms().unwrap()).unwrap();
        drop(store);
        let destination = stellar_agent_core::approval::protected_fixtures::ALLOWED_DESTINATION;
        let bad = format!("{}A", &destination[..55]);
        assert_ne!(bad, destination);
        let text = std::fs::read_to_string(so.fixture.store_path()).unwrap();
        let entry_at = text.find(so.nonce()).unwrap();
        let summary_at = entry_at + text[entry_at..].find(destination).unwrap();
        let edited = format!(
            "{}{bad}{}",
            &text[..summary_at],
            &text[summary_at + destination.len()..]
        );
        std::fs::write(so.fixture.store_path(), &edited).unwrap();
        assert!(
            stellar_agent_core::approval::verify_stored_destination(&so.stored().kind).is_err()
        );

        let options = so.challenge().await;
        assert!(options["challenge"].is_string(), "{action}: {options}");
        let initial = access.calls.load(Ordering::SeqCst);
        let (status, body) = so.post(action, &SignedOrigin::signed(&options, 4)).await;
        assert_eq!(status, StatusCode::OK, "{action}: {body}");
        if action == "reject" {
            assert_eq!(body["status"], "rejected");
            assert!(matches!(
                so.stored().kind,
                stellar_agent_core::approval::ApprovalKind::Rejected { .. }
            ));
            assert_eq!(so.rows("approval_rejected_remote").len(), 1);
        } else {
            assert_eq!(body["view"]["state"], "revoked");
            assert!(access.calls.load(Ordering::SeqCst) > initial);
            assert_eq!(
                std::fs::read_to_string(so.fixture.store_path()).unwrap(),
                edited
            );
        }
        let store = PendingApprovalStore::open(so.fixture.store_path()).unwrap();
        let stored = store.get(&neighbour.approval_nonce).unwrap();
        assert_eq!(stored.kind, neighbour.kind);
        assert!(stored.attestation_blob_b64.is_none());
        assert!(so.rows("approval_attested").is_empty());
    }
}

/// Revoking the challenge credential refuses both decisions without a row or tombstone.
#[tokio::test]
#[serial_test::serial]
async fn signed_origin_reject_refuses_a_revoked_credential() {
    for action in ["reject", "approve"] {
        let mut so = SignedOrigin::new("signed-revoked");
        let options = so.challenge().await;
        let policy = so.fixture.current_policy();
        let identity = ListenerIdentity::capture(&policy).unwrap();
        let pending = issue_intent_presence(
            &so.entry,
            &so.fixture.binding(),
            &policy,
            PresenceListener::SignedOrigin(&identity),
            None,
            now_ms().unwrap(),
            Instant::now(),
        )
        .unwrap();
        let assertion = ProtectedConsentFixture::sign_issued(&fixture_authenticator(), &pending);
        let presence = verify_presence(
            pending,
            ProtectedConsentFixture::input(&assertion),
            now_ms().unwrap(),
            Instant::now(),
        )
        .unwrap();
        let other = stellar_agent_test_support::webauthn::TestAuthenticator::from_seed(
            [0x33; 32],
            vec![0x44; 16],
        );
        so.fixture
            .sign_signed_origin_policy(&[&other], &SIGNED_CERT_SPKI_SHA256);
        let (status, body) = if action == "reject" {
            so.post(action, &SignedOrigin::signed(&options, 4)).await
        } else {
            let response = outcome_to_response(apply_decision(
                &so.context,
                Decision::Approve {
                    nonce: so.nonce().to_owned(),
                    shown_view_digest: Some(
                        approval_view_digest(&so.entry, &so.fixture.binding()).unwrap(),
                    ),
                },
                RequestIdentity::SignedOrigin(presence),
            ));
            let status = response.status();
            let bytes = to_bytes(response.into_body(), 16384).await.unwrap();
            (status, serde_json::from_slice(&bytes).unwrap())
        };
        assert_eq!(status, StatusCode::FORBIDDEN, "{action}: {body}");
        assert_eq!(body["error"], "approval.listener_policy_stale");
        assert!(!matches!(
            so.stored().kind,
            stellar_agent_core::approval::ApprovalKind::Rejected { .. }
        ));
        assert!(so.stored().attestation_blob_b64.is_none());
        assert!(so.rows("approval_rejected_remote").is_empty());
        assert!(so.rows("approval_attested").is_empty());
    }
}

/// A pin change after challenge issuance refuses rejection without a row or tombstone.
#[tokio::test]
#[serial_test::serial]
async fn signed_origin_reject_refuses_after_a_pin_change() {
    let mut so = SignedOrigin::new("signed-reject-pin");
    let options = so.challenge().await;
    so.fixture
        .sign_signed_origin_policy(&[&fixture_authenticator()], &[0xcd; 32]);
    let (status, body) = so.post("reject", &SignedOrigin::signed(&options, 4)).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    assert_eq!(body["error"], "approval.listener_policy_stale");
    assert!(!matches!(
        so.stored().kind,
        stellar_agent_core::approval::ApprovalKind::Rejected { .. }
    ));
    assert!(so.stored().attestation_blob_b64.is_none());
    assert!(so.rows("approval_rejected_remote").is_empty());
    assert!(so.rows("approval_attested").is_empty());
}

/// A signed-origin rejection with the session and CSRF value but no
/// assertion refuses and leaves the entry pending. An assertion verified
/// under the policy key rejects, records no consent and drops the challenge.
/// The row of the rejection names the passkey that signed it.
#[tokio::test]
#[serial_test::serial]
async fn signed_origin_reject_requires_an_action_assertion() {
    let so = SignedOrigin::new("signed-reject");
    for body in [json!({}), json!({"reason": "operator_cancel"})] {
        let (status, refused) = so.post("reject", &body).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{refused}");
        assert_eq!(refused["error"], "approval.presence_invalid");
    }
    let options = so.challenge().await;
    let mut wrong = SignedOrigin::signed(&options, 4);
    wrong["request_id"] = json!("00000000-0000-4000-8000-000000000000");
    let (status, refused) = so.post("reject", &wrong).await;
    assert_eq!(status, StatusCode::CONFLICT, "{refused}");
    assert_eq!(refused["error"], "approval.presence_consumed");
    let entry = so.stored();
    assert!(!matches!(
        entry.kind,
        stellar_agent_core::approval::ApprovalKind::Rejected { .. }
    ));
    assert!(so.rows("approval_rejected_remote").is_empty());

    let options = so.challenge().await;
    let assertion = SignedOrigin::signed(&options, 5);
    let (status, body) = so.post("reject", &assertion).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["status"], "rejected");
    let entry = so.stored();
    assert!(matches!(
        entry.kind,
        stellar_agent_core::approval::ApprovalKind::Rejected { .. }
    ));
    assert!(entry.attestation_blob_b64.is_none());
    let rows = so.rows("approval_rejected_remote");
    assert_eq!(rows.len(), 1);
    let expected = serde_json::to_value(
        stellar_agent_core::audit_log::AuditEntry::new_approval_rejected_remote(
            "PaymentSimulated",
            so.nonce(),
            &fixture_authenticator().credential_id_b64url(),
            "expected",
        ),
    )
    .unwrap();
    for field in [
        "approval_kind",
        "nonce_prefix",
        "operator_credential_id_redacted",
    ] {
        assert!(expected[field].is_string(), "{field}");
        assert_eq!(rows[0][field], expected[field], "{field}");
    }
    assert!(so.rows("approval_rejected").is_empty());
    assert!(so.rows("approval_attested").is_empty());
    let (status, late) = so.post("assertion", &assertion).await;
    assert_eq!(status, StatusCode::CONFLICT, "{late}");
    assert_eq!(late["error"], "approval.presence_consumed");
}

/// The exclusive policy-state guard of `fixture`'s window-state entry.
fn policy_writer(
    fixture: &ProtectedConsentFixture,
) -> stellar_agent_core::policy::state_lock::WindowStoreLock {
    stellar_agent_core::policy::state_lock::WindowStoreLock::acquire_for(
        &stellar_agent_core::profile::schema::default_policy_window_state_path_for(fixture.name()),
        &fixture.profile().policy_window_state_key_id,
    )
    .unwrap()
}

/// The consent page, challenge and assertion load the policy themselves.
/// While a policy-state writer holds the lock, the page is the busy page and
/// the others answer the retriable busy body; nothing is recorded. After the
/// writer releases, the page and the challenge succeed, and a fresh assertion
/// attests.
#[tokio::test]
#[serial_test::serial]
async fn signed_consent_policy_loads_answer_busy_beside_a_writer() {
    let so = SignedOrigin::new("signed-busy");
    let page = so.page().await;
    let challenge = json!({"consent_view_digest": page["consent_view_digest"]});
    let assertion = SignedOrigin::signed(&so.challenge().await, 3);
    let busy = busy_body();

    let writer = policy_writer(&so.fixture);
    let response = so
        .send("GET", &format!("/approval/{}", so.nonce()), None)
        .await;
    assert_busy_response(response, TRUST_LINE_SELF_HOSTED, so.nonce()).await;
    for (action, body) in [("challenge", &challenge), ("assertion", &assertion)] {
        let (status, refused) = so.post(action, body).await;
        assert_eq!(
            status,
            StatusCode::SERVICE_UNAVAILABLE,
            "{action}: {refused}"
        );
        assert_eq!(refused, busy, "{action}");
    }
    assert!(so.stored().attestation_blob_b64.is_none());
    assert!(so.rows("approval_attested").is_empty());
    drop(writer);

    assert_eq!(
        so.page().await["consent_view_digest"],
        page["consent_view_digest"]
    );
    let (status, body) = so
        .post("assertion", &SignedOrigin::signed(&so.challenge().await, 4))
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["status"], "attested");
}

/// A request that holds the approval store makes the page answer the busy
/// page, and the challenge and the assertion the busy body. Nothing is
/// recorded. The assertion spent its challenge, so a later one needs a fresh
/// challenge.
#[tokio::test]
#[serial_test::serial]
async fn consent_routes_answer_busy_beside_a_held_store() {
    let so = SignedOrigin::new("signed-store-busy");
    let page = so.page().await;
    let challenge = json!({"consent_view_digest": page["consent_view_digest"]});
    let assertion = SignedOrigin::signed(&so.challenge().await, 3);
    let held = PendingApprovalStore::open(so.fixture.store_path()).unwrap();
    let response = so
        .send("GET", &format!("/approval/{}", so.nonce()), None)
        .await;
    assert_busy_response(response, TRUST_LINE_SELF_HOSTED, so.nonce()).await;
    for (action, body) in [("challenge", &challenge), ("assertion", &assertion)] {
        let (status, refused) = so.post(action, body).await;
        assert_eq!(
            status,
            StatusCode::SERVICE_UNAVAILABLE,
            "{action}: {refused}"
        );
        assert_eq!(refused, busy_body(), "{action}");
    }
    drop(held);
    assert_eq!(
        so.page().await["consent_view_digest"],
        page["consent_view_digest"]
    );
    assert!(so.stored().attestation_blob_b64.is_none());
    assert!(so.rows("approval_attested").is_empty());

    let (_, spent) = so.post("assertion", &assertion).await;
    assert_eq!(spent["error"], "approval.presence_consumed", "{spent}");
    let (status, body) = so
        .post("assertion", &SignedOrigin::signed(&so.challenge().await, 4))
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["status"], "attested");
}

/// The same consent routes keep their answers for an invalid policy: the
/// challenge refuses as an unavailable policy, not as busy.
#[tokio::test]
#[serial_test::serial]
async fn signed_consent_keeps_its_answer_for_an_invalid_policy() {
    let so = SignedOrigin::new("signed-invalid");
    let page = so.page().await;
    let policy_path = so.fixture.policy_path();
    let signed = std::fs::read_to_string(&policy_path).unwrap();
    std::fs::write(&policy_path, "not a policy").unwrap();
    let (status, refused) = so
        .post(
            "challenge",
            &json!({"consent_view_digest": page["consent_view_digest"]}),
        )
        .await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{refused}");
    assert_eq!(refused["error"], "approval.presence_policy_unavailable");
    std::fs::write(&policy_path, signed).unwrap();
    so.challenge().await;
}

/// A gate that admits the mutation and answers `status` when the route reads
/// its session again, as the listener does when the policy-state lock turns
/// busy between the two reads.
struct SecondReadGate(StatusCode);

impl ConsentSessionGate for SecondReadGate {
    type Session = ();

    fn session(&self, _headers: &HeaderMap) -> Result<(), Response> {
        Err(self.0.into_response())
    }

    fn authorize_mutation(&self, _headers: &HeaderMap, _nonce: &str) -> Result<(), Response> {
        Ok(())
    }

    fn session_key(&self, _session: &()) -> String {
        String::new()
    }

    fn csrf(&self, _session: &(), _nonce: &str) -> String {
        String::new()
    }
}

/// A busy second session read refuses as a busy policy, which answers the
/// retriable busy body; any other refusal there is a consumed challenge.
#[test]
#[serial_test::serial]
fn a_busy_second_session_read_passes_through() {
    let headers = HeaderMap::new();
    let busy =
        session_again(&SecondReadGate(StatusCode::SERVICE_UNAVAILABLE), &headers).unwrap_err();
    assert_eq!(busy.code(), "approval.presence_policy_busy");
    let state = Harness::new().state;
    let response = state.error_response(&busy);
    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
    let gone = session_again(&SecondReadGate(StatusCode::NOT_FOUND), &headers).unwrap_err();
    assert_eq!(gone.code(), "approval.presence_consumed");
    assert_eq!(state.error_response(&gone).status(), StatusCode::CONFLICT);
}

/// The retriable busy body of a busy policy-state lock, with the text the
/// page shows.
fn busy_body() -> serde_json::Value {
    json!({
        "error": "store_busy",
        "message": "The wallet is busy with another request; try again.",
        "retriable": true,
    })
}

/// A writer that holds the lock before the admission of a consent
/// assertion, a rejection or a revocation makes it answer the busy body.
/// The challenge, the entry, the audit log and the revocation adapter stay
/// unchanged. The same body succeeds after the release, and a replay fails.
#[tokio::test]
#[serial_test::serial]
async fn signed_actions_answer_busy_at_admission_then_succeed() {
    use std::sync::atomic::Ordering;
    for action in ["assertion", "reject", "revoke"] {
        let access = Arc::new(crate::tests::CountingRevocations::new());
        let so = SignedOrigin::with_revocation("signed-admission", Some(access.clone()));
        let body = SignedOrigin::signed(&so.challenge().await, 3);
        let stored = serde_json::to_value(so.stored()).unwrap();
        let calls = access.calls.load(Ordering::SeqCst);

        let writer = policy_writer(&so.fixture);
        let (status, refused) = so.post(action, &body).await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{action}");
        assert_eq!(refused, busy_body(), "{action}");
        assert_eq!(
            serde_json::to_value(so.stored()).unwrap(),
            stored,
            "{action}"
        );
        assert!(so.rows("approval_attested").is_empty(), "{action}");
        assert!(so.rows("approval_rejected_remote").is_empty(), "{action}");
        assert_eq!(access.calls.load(Ordering::SeqCst), calls, "{action}");
        drop(writer);

        let (status, done) = so.post(action, &body).await;
        assert_eq!(status, StatusCode::OK, "{action}: {done}");
        match action {
            "assertion" => {
                assert_eq!(done["status"], "attested");
                assert!(so.stored().attestation_blob_b64.is_some());
                assert_eq!(so.rows("approval_attested").len(), 1);
            }
            "reject" => {
                assert_eq!(done["status"], "rejected");
                assert_eq!(so.rows("approval_rejected_remote").len(), 1);
                assert!(so.stored().attestation_blob_b64.is_none());
            }
            _ => {
                assert_eq!(done["view"]["state"], "revoked");
                assert_eq!(access.calls.load(Ordering::SeqCst), calls + 2);
                assert!(so.rows("approval_attested").is_empty());
            }
        }
        let (status, replay) = so.post(action, &body).await;
        assert_eq!(status, StatusCode::CONFLICT, "{action}: {replay}");
    }
}

/// A gate whose check of a verified presence runs a policy-state writer on
/// another thread and records whether it took the lock.
struct WriterProbeGate {
    inner: HttpsSessionGate,
    writer: Arc<dyn Fn() -> bool + Send + Sync>,
    took: Arc<Mutex<Vec<bool>>>,
}

impl ConsentSessionGate for WriterProbeGate {
    type Session = test_support::HttpsGateSession;

    fn session(&self, headers: &HeaderMap) -> Result<Self::Session, Response> {
        self.inner.session(headers)
    }

    fn authorize_mutation(&self, headers: &HeaderMap, nonce: &str) -> Result<(), Response> {
        self.inner.authorize_mutation(headers, nonce)
    }

    fn session_key(&self, session: &Self::Session) -> String {
        self.inner.session_key(session)
    }

    fn csrf(&self, session: &Self::Session, nonce: &str) -> String {
        self.inner.csrf(session, nonce)
    }

    fn verified(&self, _presence: &VerifiedPresence) -> Result<(), WalletError> {
        let writer = self.writer.clone();
        let took = std::thread::spawn(move || writer()).join().unwrap();
        self.took.lock().unwrap().push(took);
        Ok(())
    }
}

/// A writer that arrives after the admission of a consent assertion or a
/// rejection, once the challenge is consumed, cannot take the lock. The
/// request completes with 200, and the writer then takes the lock.
#[tokio::test]
#[serial_test::serial]
async fn a_writer_after_consent_admission_waits_for_the_decision() {
    for action in ["assertion", "reject"] {
        let took = Arc::new(Mutex::new(Vec::new()));
        let seen = took.clone();
        let name = "signed-probe";
        // The fixture's home is set when the gate is made, so both paths
        // resolve under it.
        let so = SignedOrigin::with_gate(name, None, move |inner| {
            let window =
                stellar_agent_core::profile::schema::default_policy_window_state_path_for(name);
            assert!(std::env::var_os("STELLAR_AGENT_HOME").is_some());
            let key = stellar_agent_core::profile::loader::load_from_dir_without_overlays(
                name,
                &stellar_agent_core::profile::schema::default_profile_dir().unwrap(),
                None,
            )
            .unwrap()
            .policy_window_state_key_id;
            WriterProbeGate {
                inner,
                writer: Arc::new(move || {
                    stellar_agent_core::policy::state_lock::WindowStoreLock::acquire_for_with_retry(
                        &window, &key,
                    )
                    .is_ok()
                }),
                took: seen,
            }
        });
        let body = SignedOrigin::signed(&so.challenge().await, 3);
        let (status, done) = so.post(action, &body).await;
        assert_eq!(status, StatusCode::OK, "{action}: {done}");
        assert_eq!(*took.lock().unwrap(), vec![false], "{action}");
        drop(policy_writer(&so.fixture));
    }
}

/// The decision path reads the policy again before it approves, rejects or
/// revokes. A writer that holds the lock refuses each as busy, and an
/// invalid policy refuses each as unavailable, also under the writer. None
/// records consent, a rejection or a revocation.
#[tokio::test]
#[serial_test::serial]
async fn decision_loads_answer_busy_and_unavailable_apart() {
    use std::sync::atomic::Ordering;
    let access = Arc::new(crate::tests::CountingRevocations::new());
    let so = SignedOrigin::with_revocation("signed-decision-loads", Some(access.clone()));
    let presence = || {
        let policy = so.fixture.current_policy();
        let identity = ListenerIdentity::capture(&policy).unwrap();
        let pending = issue_intent_presence(
            &so.entry,
            &so.fixture.binding(),
            &policy,
            PresenceListener::SignedOrigin(&identity),
            None,
            now_ms().unwrap(),
            Instant::now(),
        )
        .unwrap();
        let assertion = ProtectedConsentFixture::sign_issued(&fixture_authenticator(), &pending);
        verify_presence(
            pending,
            ProtectedConsentFixture::input(&assertion),
            now_ms().unwrap(),
            Instant::now(),
        )
        .unwrap()
    };
    let presences: Vec<_> = (0..6).map(|_| presence()).collect();
    let mut presences = presences.into_iter();
    let nonce = so.nonce().to_owned();
    let mut decide = |action: &str| {
        let decision = match action {
            "approve" => Decision::Approve {
                nonce: nonce.clone(),
                shown_view_digest: Some(
                    approval_view_digest(&so.entry, &so.fixture.binding()).unwrap(),
                ),
            },
            "reject" => Decision::Reject {
                nonce: nonce.clone(),
            },
            _ => Decision::Revoke {
                nonce: nonce.clone(),
            },
        };
        outcome_to_response(apply_decision(
            &so.context,
            decision,
            RequestIdentity::SignedOrigin(presences.next().unwrap()),
        ))
    };
    let stored = serde_json::to_value(so.stored()).unwrap();
    let calls = access.calls.load(Ordering::SeqCst);
    let writer = policy_writer(&so.fixture);
    let path = so.fixture.policy_path();
    let signed = std::fs::read_to_string(&path).unwrap();
    for action in ["approve", "reject", "revoke"] {
        let response = decide(action);
        assert_eq!(
            response.status(),
            StatusCode::SERVICE_UNAVAILABLE,
            "{action}"
        );
        let bytes = to_bytes(response.into_body(), 16384).await.unwrap();
        let body: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(body, busy_body(), "{action}");
    }
    std::fs::write(&path, "not a policy").unwrap();
    for action in ["approve", "reject", "revoke"] {
        let response = decide(action);
        assert_eq!(
            response.status(),
            StatusCode::SERVICE_UNAVAILABLE,
            "{action}"
        );
        let bytes = to_bytes(response.into_body(), 16384).await.unwrap();
        let body: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(
            body["error"], "approval.presence_policy_unavailable",
            "{action}"
        );
    }
    drop(writer);
    std::fs::write(&path, signed).unwrap();
    assert_eq!(serde_json::to_value(so.stored()).unwrap(), stored);
    assert!(so.rows("approval_attested").is_empty());
    assert!(so.rows("approval_rejected_remote").is_empty());
    assert_eq!(access.calls.load(Ordering::SeqCst), calls);
}

/// The detail page of an attested trustline clawback opt-in first loads the
/// policy for its attestation key. A writer that holds the lock makes it
/// answer the busy page, and an invalid policy answers unavailable without a
/// reload, also under the writer. The page renders after both and shows the
/// next step, not the attestation.
#[tokio::test]
#[serial_test::serial]
async fn the_reshow_load_answers_busy_and_unavailable_apart() {
    let mut h = Harness::named("reshow");
    let entry = PendingApproval::new_trustline_clawback_opt_in_pending(
        "stellar:mainnet".to_owned(),
        "USDC".to_owned(),
        "GBBD47IF6LWK7P7MDEVSCWR7DPUWV3NY3DTQEVFL4NAT4AQH3ZLLFLA5".to_owned(),
        process_uid_for_attestation().unwrap(),
        600_000,
    )
    .unwrap();
    h.replace_entry(entry);
    let options = h.challenge().await;
    let (status, body) = h.post("assertion", h.signed(&options, 5), "").await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["message"], APPROVED_MESSAGE, "{body}");
    let nonce = h.entry.approval_nonce.clone();
    let recorded = recorded_blob(&h.fixture, &nonce);
    assert!(!body.to_string().contains(&recorded), "{body}");
    let mut writer = Some(policy_writer(&h.fixture));
    assert_busy_response(
        detail(&h.state, &h.session, &nonce),
        TRUST_LINE_LOOPBACK,
        &nonce,
    )
    .await;
    let path = h.fixture.policy_path();
    let signed = std::fs::read_to_string(&path).unwrap();
    std::fs::write(&path, "not a policy").unwrap();
    for held in ["held", "released"] {
        let response = detail(&h.state, &h.session, &nonce);
        assert!(!response.headers().contains_key(header::REFRESH), "{held}");
        let (status, body) = page_text(response).await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{held}: {body}");
        assert!(
            body.contains("approval.presence_policy_unavailable"),
            "{held}: {body}"
        );
        drop(writer.take());
    }
    std::fs::write(&path, signed).unwrap();
    let (status, body) = page_text(detail(&h.state, &h.session, &nonce)).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert!(body.contains(APPROVED_MESSAGE), "{body}");
    assert!(!body.contains(&recorded), "{body}");
}

/// Two opt-ins for one asset, of which the shown one holds the attestation of
/// the other: its page refuses, although the other is valid. The page of the
/// valid one renders, and the trustline gate accepts any valid opt-in.
#[tokio::test]
#[serial_test::serial]
async fn an_opt_in_page_checks_only_its_own_receipt() {
    const ISSUER: &str = "GBBD47IF6LWK7P7MDEVSCWR7DPUWV3NY3DTQEVFL4NAT4AQH3ZLLFLA5";
    let h = Harness::named("opt-in-receipt");
    let shown = fixtures::clawback_opt_in_pending("stellar:mainnet", ISSUER);
    let valid = fixtures::clawback_opt_in_pending("stellar:mainnet", ISSUER);
    for entry in [&shown, &valid] {
        PendingApprovalStore::open(h.fixture.store_path())
            .unwrap()
            .insert(entry.clone(), now_ms().unwrap())
            .unwrap();
        let outcome = crate::decision::presence_approve(&h.decision(), &h.fixture, entry);
        assert!(matches!(outcome, Outcome::Attested { .. }), "{outcome:?}");
    }
    let (status, body) = page_text(detail(&h.state, &h.session, &shown.approval_nonce)).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    fixtures::replace_recorded_attestation(
        &h.fixture.store_path(),
        &shown.approval_nonce,
        Some(&recorded_blob(&h.fixture, &valid.approval_nonce)),
    );

    let (status, body) = page_text(detail(&h.state, &h.session, &shown.approval_nonce)).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    assert!(body.contains("approval.presence_invalid"), "{body}");
    let (status, body) = page_text(detail(&h.state, &h.session, &valid.approval_nonce)).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert!(body.contains(APPROVED_MESSAGE), "{body}");
    assert!(
        PendingApprovalStore::open(h.fixture.store_path())
            .unwrap()
            .verified_trustline_clawback_opt_in(
                &stellar_agent_core::approval::protected_fixtures::ATTESTATION_KEY,
                &h.fixture.binding(),
                h.fixture.profile().protection_requirements(),
                Some(&h.fixture.current_policy()),
                "USDC",
                ISSUER,
                now_ms().unwrap(),
            )
    );
}

/// A writer that holds the lock before the startup load of a mainnet inbox
/// refuses the start as a busy policy, not as an unavailable one. The inbox
/// starts once the writer releases.
#[tokio::test]
#[serial_test::serial]
async fn a_busy_inbox_start_keeps_the_busy_refusal() {
    let fixture = ProtectedConsentFixture::new("inbox-start-busy");
    let start = || {
        crate::start_serve(crate::ServeConfig::new(
            "127.0.0.1:0".parse().unwrap(),
            Harness::context_of(&fixture),
            tokio::sync::mpsc::unbounded_channel().0,
            false,
        ))
    };
    let writer = policy_writer(&fixture);
    let Err(error) = start().await else {
        panic!("the inbox started beside a policy-state writer");
    };
    assert_eq!(
        error.presence_failure().map(|failure| failure.code()),
        Some("approval.presence_policy_busy")
    );
    drop(writer);
    start().await.unwrap().shutdown().await.unwrap();
}

// ── Durable consent ─────────────────────────────────────────────────────────

/// The attestation the inbox of `fixture` records for `nonce`.
fn recorded_blob(fixture: &ProtectedConsentFixture, nonce: &str) -> String {
    PendingApprovalStore::open(fixture.store_path())
        .unwrap()
        .get(nonce)
        .unwrap()
        .attestation_blob_b64
        .clone()
        .unwrap()
}

/// The body of the stored page of the entry `nonce` at the signed origin.
async fn signed_stored_page(so: &SignedOrigin) -> String {
    let response = so
        .send("GET", &format!("/approval/{}", so.nonce()), None)
        .await;
    let (status, html) = page_text(response).await;
    assert_eq!(status, StatusCode::OK, "{html}");
    html
}

/// The page of an expired, rejected, spent or approved entry at a signed origin
/// has nothing to press: no action, no way back and no activity value in its
/// island. It does not ask to restart a command.
#[tokio::test]
#[serial_test::serial]
async fn signed_origin_pages_of_settled_entries_offer_no_action() {
    for (state, notice) in [
        (
            "expired",
            "This request has expired. Ask the agent for a new request.",
        ),
        ("rejected", "This request was rejected. Nothing was signed."),
        ("spent", "This approval was already spent on a submission."),
        (
            "approved",
            "Already resolved. Consent for this request is recorded.",
        ),
    ] {
        let so = SignedOrigin::new("signed-settled");
        let path = so.fixture.store_path();
        if state == "approved" {
            let options = so.challenge().await;
            let (_, body) = so
                .post("assertion", &SignedOrigin::signed(&options, 3))
                .await;
            assert_eq!(body["status"], "attested", "{body}");
        } else if state == "expired" {
            fixtures::edit_inbox_row(&path, so.nonce(), fixtures::EXPIRE_ROW);
        } else {
            let mut store = PendingApprovalStore::open(path).unwrap();
            let settled = if state == "rejected" {
                store.reject(so.nonce(), now_ms().unwrap(), 3_600_000)
            } else {
                store.consume(
                    so.nonce(),
                    &"ab".repeat(32),
                    stellar_agent_core::approval::ConsumedOutcome::Confirmed,
                )
            };
            assert!(settled.unwrap(), "{state}");
        }
        let html = signed_stored_page(&so).await;
        assert!(html.contains(notice), "{state}: {html}");
        for absent in [
            "<button",
            "Back to inbox",
            "activity_csrf",
            "Restart the command",
        ] {
            assert!(!html.contains(absent), "{state} {absent}: {html}");
        }
    }
}

/// The not-found page at a signed origin does not claim to stay on the
/// reader's machine.
#[tokio::test]
#[serial_test::serial]
async fn signed_origin_not_found_page_claims_self_hosting() {
    let so = SignedOrigin::new("signed-missing");
    let mut store = PendingApprovalStore::open(so.fixture.store_path()).unwrap();
    assert!(store.remove(so.nonce()).unwrap());
    drop(store);
    let page = format!("/approval/{}", so.nonce());
    let (status, html) = page_text(so.send("GET", &page, None).await).await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{html}");
    assert!(html.contains(TRUST_LINE_SELF_HOSTED), "{html}");
    assert!(!html.contains(TRUST_LINE_LOOPBACK), "{html}");
}

/// An entry of another OS user names the command to run only on the wallet
/// host.
#[tokio::test]
#[serial_test::serial]
async fn a_foreign_entry_names_the_command_only_on_the_wallet_host() {
    let foreign: fixtures::InboxRowEdit = |row| {
        row["process_uid"] = "\"4294967294\"".parse().unwrap();
    };
    let request = json!({"consent_view_digest": ""});

    let h = Harness::new();
    fixtures::edit_inbox_row(&h.fixture.store_path(), &h.entry.approval_nonce, foreign);
    let (_, local) = h.post("challenge", request.clone(), "").await;
    let so = SignedOrigin::new("signed-foreign");
    fixtures::edit_inbox_row(&so.fixture.store_path(), so.nonce(), foreign);
    let (status, signed) = so.post("challenge", &request).await;

    assert_eq!(status, StatusCode::OK, "{signed}");
    assert_eq!(local["status"], "user_mismatch", "{local}");
    assert_eq!(signed["status"], "user_mismatch", "{signed}");
    let local = local["message"].as_str().unwrap();
    assert!(local.contains("run `approve serve`"), "{local}");
    assert_eq!(
        signed["message"],
        "This request belongs to another user of the wallet host."
    );
}

/// Every inbox response that reports a value approval follows its durable
/// consent, on the loopback inbox and at the signed origin. The assertion
/// completes the consent of the row it wrote before it answers. The stored
/// page completes it as recovered before it says `Approved`. Neither shows the
/// recorded attestation.
#[tokio::test]
#[serial_test::serial]
async fn inbox_consent_completes_before_every_approved_response() {
    use crate::decision::ConsentRowSource::{Recovered, Written};
    {
        let h = Harness::named("consent-loopback");
        let nonce = h.entry.approval_nonce.clone();
        let options = h.challenge().await;
        let (status, body) = h.post("assertion", h.signed(&options, 5), "").await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(body["message"], APPROVED_MESSAGE, "{body}");
        assert!(body.get("attestation").is_none(), "{body}");
        assert_eq!(h.consent.calls(), [(nonce.clone(), Written)]);
        let (status, html) = page_text(detail(&h.state, &h.session, &nonce)).await;
        assert_eq!(status, StatusCode::OK, "{html}");
        assert!(html.contains(APPROVED_MESSAGE), "{html}");
        assert!(!html.contains(&recorded_blob(&h.fixture, &nonce)), "{html}");
        assert_eq!(
            h.consent.calls(),
            [(nonce.clone(), Written), (nonce, Recovered)]
        );
    }
    let so = SignedOrigin::new("consent-signed");
    let nonce = so.nonce().to_owned();
    let options = so.challenge().await;
    let (status, body) = so
        .post("assertion", &SignedOrigin::signed(&options, 3))
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["message"], APPROVED_MESSAGE, "{body}");
    assert!(body.get("attestation").is_none(), "{body}");
    assert_eq!(so.consent.calls(), [(nonce.clone(), Written)]);
    let html = signed_stored_page(&so).await;
    assert!(html.contains(APPROVED_MESSAGE), "{html}");
    let blob = so.stored().attestation_blob_b64.unwrap();
    assert!(!html.contains(&blob), "{html}");
    assert_eq!(
        so.consent.calls(),
        [(nonce.clone(), Written), (nonce, Recovered)]
    );
}

/// A refused completion says `Approved` on neither listener: the assertion
/// answers unavailable and the stored page renders without the next step. The
/// entry stays attested, so a later completion can succeed.
#[tokio::test]
#[serial_test::serial]
async fn inbox_completion_failure_does_not_say_approved() {
    use std::sync::atomic::Ordering;
    {
        let h = Harness::named("consent-refused-loopback");
        h.consent.refuse.store(true, Ordering::SeqCst);
        let nonce = h.entry.approval_nonce.clone();
        let options = h.challenge().await;
        let (status, body) = h.post("assertion", h.signed(&options, 5), "").await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{body}");
        assert!(body.get("message").is_none(), "{body}");
        let blob = recorded_blob(&h.fixture, &nonce);
        let (status, html) = page_text(detail(&h.state, &h.session, &nonce)).await;
        assert_eq!(status, StatusCode::OK, "{html}");
        assert!(!html.contains(APPROVED_MESSAGE), "{html}");
        assert!(!html.contains(&blob), "{html}");
        assert_eq!(h.consent.calls().len(), 2);
        h.consent.refuse.store(false, Ordering::SeqCst);
        let (_, html) = page_text(detail(&h.state, &h.session, &nonce)).await;
        assert!(html.contains(APPROVED_MESSAGE), "{html}");
    }
    let so = SignedOrigin::new("consent-refused-signed");
    so.consent.refuse.store(true, Ordering::SeqCst);
    let options = so.challenge().await;
    let (status, body) = so
        .post("assertion", &SignedOrigin::signed(&options, 3))
        .await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{body}");
    assert!(body.get("message").is_none(), "{body}");
    let blob = so.stored().attestation_blob_b64.unwrap();
    let html = signed_stored_page(&so).await;
    assert!(!html.contains(APPROVED_MESSAGE), "{html}");
    assert!(!html.contains(&blob), "{html}");
}

/// The `approval_attested` rows in the audit log of `fixture`.
fn attested_rows(fixture: &ProtectedConsentFixture) -> usize {
    std::fs::read_to_string(fixture.audit_path())
        .unwrap_or_default()
        .lines()
        .filter(|line| line.contains("\"approval_attested\""))
        .count()
}

/// A retried assertion on the loopback inbox, whose challenge the first
/// assertion consumed, completes the attested entry's consent from its
/// stored proof before the consumed refusal. It issues no challenge and
/// writes no row; a refused completion answers with its own refusal.
#[tokio::test]
#[serial_test::serial]
async fn a_loopback_retry_recovers_consent_before_the_consumed_refusal() {
    use crate::decision::ConsentRowSource::{Recovered, Written};
    let h = Harness::named("retry-loopback");
    let nonce = h.entry.approval_nonce.clone();
    let assertion = h.signed(&h.challenge().await, 5);
    let (status, body) = h.post("assertion", assertion.clone(), "").await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let (_, body) = h.post("assertion", assertion.clone(), "").await;
    assert_eq!(body["error"], "approval.presence_consumed", "{body}");
    assert_eq!(
        h.consent.calls(),
        [(nonce.clone(), Written), (nonce.clone(), Recovered)]
    );
    assert!(h.state.challenges.lock().unwrap().is_empty());
    assert_eq!(attested_rows(&h.fixture), 1);
    h.consent
        .refuse
        .store(true, std::sync::atomic::Ordering::SeqCst);
    let (_, body) = h.post("assertion", assertion, "").await;
    assert_eq!(body["error"], "approval.presence_unavailable", "{body}");
    assert_eq!(h.consent.calls().len(), 3);
}

/// A retried assertion beside a held approval store answers the busy body, and
/// a repeat after the release completes the consent. A store that cannot be
/// read keeps the consumed refusal.
#[tokio::test]
#[serial_test::serial]
async fn a_retry_beside_a_held_store_is_busy_and_recovers_after_the_release() {
    use crate::decision::ConsentRowSource::{Recovered, Written};
    let h = Harness::named("retry-store-busy");
    let nonce = h.entry.approval_nonce.clone();
    let assertion = h.signed(&h.challenge().await, 5);
    let (status, body) = h.post("assertion", assertion.clone(), "").await;
    assert_eq!(status, StatusCode::OK, "{body}");

    let held = PendingApprovalStore::open(h.fixture.store_path()).unwrap();
    let (status, body) = h.post("assertion", assertion.clone(), "").await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{body}");
    assert_eq!(body, busy_body());
    assert_eq!(h.consent.calls(), [(nonce.clone(), Written)]);
    drop(held);

    let stored = std::fs::read(h.fixture.store_path()).unwrap();
    std::fs::write(h.fixture.store_path(), "not a store").unwrap();
    let (_, body) = h.post("assertion", assertion.clone(), "").await;
    assert_eq!(body["error"], "approval.presence_consumed", "{body}");
    assert_eq!(h.consent.calls(), [(nonce.clone(), Written)]);
    std::fs::write(h.fixture.store_path(), stored).unwrap();

    let (_, body) = h.post("assertion", assertion, "").await;
    assert_eq!(body["error"], "approval.presence_consumed", "{body}");
    assert_eq!(
        h.consent.calls(),
        [(nonce.clone(), Written), (nonce, Recovered)]
    );
}

/// The signed-origin listener recovers a retried assertion as the loopback
/// inbox does: completion before the consumed refusal, no row.
#[tokio::test]
#[serial_test::serial]
async fn a_signed_origin_retry_recovers_consent_before_the_consumed_refusal() {
    use crate::decision::ConsentRowSource::{Recovered, Written};
    let so = SignedOrigin::new("retry-signed");
    let nonce = so.nonce().to_owned();
    let assertion = SignedOrigin::signed(&so.challenge().await, 3);
    let (status, body) = so.post("assertion", &assertion).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let (_, body) = so.post("assertion", &assertion).await;
    assert_eq!(body["error"], "approval.presence_consumed", "{body}");
    assert_eq!(
        so.consent.calls(),
        [(nonce.clone(), Written), (nonce, Recovered)]
    );
    assert_eq!(so.rows("approval_attested").len(), 1);
}
