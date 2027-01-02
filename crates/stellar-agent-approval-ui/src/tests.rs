//! Router-level HTTP tests for the approval-inbox server.
//!
//! These drive the assembled `Router` via `tower::ServiceExt::oneshot`, so they
//! exercise the full middleware stack (Host / Origin / security headers / body
//! limit) plus the session-cookie and CSRF auth boundary against a real
//! `PendingApprovalStore` and mock keyring.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "test-only; panics acceptable in unit tests"
)]

const SOURCE_G: &str = "GAQAA5L65LSYH7CQ3VTJ7F3HHLGCL3DSLAR2Y47263D56MNNGHSQSTVY";
const DEST_G: &str = "GBPXXOA5N4JYPESHAADMQKBPWZWQDQ64ZV6ZL2S3LAGW4SY7NTCMWIVL";

// ChangeTrust with transaction source [1; 32] and operation source [2; 32].
const CHANGE_TRUST_ENVELOPE: &str = concat!(
    "AAAAAgAAAAABAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQAAAGQAAAAAAAAAAQAAAAAA",
    "AAAAAAAAAQAAAAEAAAAAAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgIAAAAGAAAAAVVT",
    "REMAAAAABAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAR//////////wAAAAAAAAAA",
);

use std::net::SocketAddr;
use std::sync::{Arc, Mutex as StdMutex};

use axum::Router;
use axum::body::{Body, to_bytes};
use axum::http::{Request, StatusCode, header};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use keyring_core::Entry as KeyringEntry;
use serial_test::serial;
use tempfile::TempDir;
use tower::ServiceExt as _;

use stellar_agent_core::approval::AttestedApprover;
use stellar_agent_core::approval::attestation::{compute_attestation_v4, verify_attestation};
use stellar_agent_core::approval::{
    ApprovalKind, DEFAULT_TTL_MS, PendingApproval, PendingApprovalStore, approval_view_digest,
    decode_sha256_hex, fixtures, process_uid_for_attestation,
};
use stellar_agent_core::audit_log::writer::AuditWriter;
use stellar_agent_core::profile::schema::KeyringEntryRef;
use stellar_agent_core::timefmt;
use stellar_agent_loopback_http::brand::TRUST_LINE_LOOPBACK;

use crate::auth::{
    AuthState, OpaqueToken, SESSION_ABSOLUTE_TIMEOUT, SESSION_IDLE_TIMEOUT, SessionClock,
    SessionPurpose, compute_csrf,
};
use crate::decision::DecisionContext;
use crate::presence::test_support::assert_busy_page;
use crate::{PageIdentity, ServeConfig, ServeStartError, ServeState, build_router, start_serve};

/// A pair with one connection whose request never ends, so it outlives every
/// graceful shutdown. The connection stays open while the stream lives.
pub(crate) async fn stalled_pair() -> (
    stellar_agent_loopback_http::PairServer,
    tokio::net::TcpStream,
) {
    use tokio::io::AsyncWriteExt as _;
    let entered = Arc::new(tokio::sync::Notify::new());
    let handler_entered = Arc::clone(&entered);
    let router = Router::new().fallback(move || async move {
        handler_entered.notify_one();
        std::future::pending::<()>().await;
    });
    let pair = stellar_agent_loopback_http::LoopbackPair::bind(0)
        .await
        .unwrap();
    let address = pair.v4_addr();
    let server = pair.serve(router);
    let mut stream = tokio::net::TcpStream::connect(address).await.unwrap();
    stream
        .write_all(b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n")
        .await
        .unwrap();
    entered.notified().await;
    (server, stream)
}

/// A listener or watcher task that outlives the shutdown deadline has ended
/// when the shutdown returns, for the single listener, the pair and the watcher.
#[tokio::test]
async fn shutdown_ends_a_task_that_outlives_the_deadline() {
    use crate::{InboxServer, ServeHandle, ServeShutdownError};
    for stalled in ["single listener", "pair", "watcher"] {
        let (shutdown_tx, _shutdown_rx) = tokio::sync::oneshot::channel();
        let (watcher_shutdown_tx, _watcher_rx) = tokio::sync::oneshot::channel();
        let single = |stalls: bool| InboxServer::Single {
            shutdown_tx,
            join: tokio::spawn(async move {
                if stalls {
                    std::future::pending::<()>().await;
                }
            }),
        };
        let stalls = stalled == "watcher";
        let watcher_join = tokio::spawn(async move {
            if stalls {
                std::future::pending::<()>().await;
            }
        });
        let watcher = watcher_join.abort_handle();
        // The stream keeps the connection of the pair open until the end.
        let (server, _stream) = if stalled == "pair" {
            let (pair, stream) = stalled_pair().await;
            (InboxServer::Pair(pair), Some(stream))
        } else {
            (single(stalled == "single listener"), None)
        };
        let handle = ServeHandle {
            local_addr: "127.0.0.1:0".parse().unwrap(),
            bootstrap_host: "localhost",
            bootstrap_token_hex: String::new(),
            server,
            watcher_shutdown_tx,
            watcher_join,
        };
        let mut tasks = handle.listener_tasks();
        tasks.push(watcher);
        tokio::time::pause();
        let result = handle.shutdown().await;
        // Checked without yielding, so the shutdown itself waited for the end.
        assert!(
            tasks.iter().all(tokio::task::AbortHandle::is_finished),
            "{stalled}"
        );
        assert!(
            matches!(result, Err(ServeShutdownError::Timeout)),
            "{stalled}: {result:?}"
        );
        tokio::time::resume();
    }
}

/// The approve body a freshly loaded detail page sends: the view digest of
/// the entry the store holds for `nonce` now, or `null` when the page would
/// carry none. `the_detail_page_carries_the_digest_of_the_entry_it_renders`
/// pins that the page carries exactly this value.
pub(crate) fn view_digest_body_for(ctx: &DecisionContext, nonce: &str) -> Body {
    let store = PendingApprovalStore::open(ctx.store_path.clone()).unwrap();
    let digest = store
        .get(nonce)
        .and_then(|entry| approval_view_digest(entry, &ctx.context.binding()).ok())
        .map(|digest| stellar_agent_core::hex::encode(&digest));
    Body::from(serde_json::json!({ "view_digest": digest }).to_string())
}

const BOUND: &str = "127.0.0.1:8080";
const HOST: &str = "127.0.0.1:8080";
const ORIGIN: &str = "http://127.0.0.1:8080";

pub(crate) struct Harness {
    _dir: TempDir,
    state: ServeState,
    pub(crate) store_path: std::path::PathBuf,
    audit_path: std::path::PathBuf,
    bootstrap_hex: String,
    raw_key: [u8; 32],
    clock: SessionClock,
    proof: StdMutex<Option<String>>,
}

impl Harness {
    pub(crate) fn new(tag: &str) -> Self {
        stellar_agent_test_support::keyring_mock::install().unwrap();
        let dir = TempDir::new().unwrap();
        let store_path = dir.path().join("default.toml");
        let audit_path = dir.path().join("audit.log");
        let grant_path = dir.path().join("grants.toml");
        let svc = format!("stellar-agent-attestation-ui-router-{tag}");
        let raw_key = [0xABu8; 32];
        KeyringEntry::new(&svc, "default")
            .unwrap()
            .set_password(&URL_SAFE_NO_PAD.encode(raw_key))
            .unwrap();

        let audit_writer = Arc::new(StdMutex::new(
            AuditWriter::open(audit_path.clone(), None).expect("audit writer"),
        ));
        let ctx = DecisionContext::new(
            stellar_agent_core::approval::ApprovalContext::from_profile(
                "ui-router-test",
                &stellar_agent_core::profile::schema::Profile::builder_testnet(
                    "svc", "default", "nonce", "default",
                )
                .build(),
            ),
            store_path.clone(),
            KeyringEntryRef::new(svc, "default"),
            stellar_agent_core::profile::owner_key::OwnerKeyContext::for_profile_name("ui-test"),
            crate::decision::shared_writer(audit_writer),
            Some(grant_path),
        )
        .with_consent_recording(Arc::new(RecordingConsent::default()));
        let bootstrap = OpaqueToken::generate();
        let bootstrap_hex = bootstrap.to_hex();
        let clock = SessionClock::manual();
        let state = ServeState {
            presence: None,
            auth: Arc::new(StdMutex::new(AuthState::with_clock(
                bootstrap,
                SessionPurpose::Inbox,
                clock.clone(),
            ))),
            ctx: Arc::new(ctx),
            identity: Arc::new(PageIdentity::neutral()),
            include_expired: false,
        };
        Self {
            _dir: dir,
            state,
            store_path,
            audit_path,
            bootstrap_hex,
            raw_key,
            clock,
            proof: StdMutex::new(None),
        }
    }

    pub(crate) fn router(&self) -> Router {
        let bound: SocketAddr = BOUND.parse().unwrap();
        build_router(self.state.clone(), bound)
    }

    /// The body the detail page's approve sends for `nonce` (see
    /// [`view_digest_body_for`]).
    pub(crate) fn view_digest_body(&self, nonce: &str) -> Body {
        view_digest_body_for(&self.state.ctx, nonce)
    }

    pub(crate) fn insert(&self, entry: PendingApproval) -> String {
        let nonce = entry.approval_nonce.clone();
        let mut store = PendingApprovalStore::open(self.store_path.clone()).unwrap();
        store
            .insert(entry, timefmt::now_unix_ms().unwrap())
            .unwrap();
        nonce
    }

    /// Perform the bootstrap exchange and return the session cookie header
    /// value. The session proof the bootstrap page carries is kept for
    /// [`Self::proof`].
    pub(crate) async fn bootstrap(&self) -> String {
        let req = Request::builder()
            .uri(format!("/bootstrap/{}", self.bootstrap_hex))
            .header(header::HOST, HOST)
            .body(Body::empty())
            .unwrap();
        let resp = self.router().oneshot(req).await.unwrap();
        let (cookie, proof) = read_bootstrap_response(resp).await;
        *self.proof.lock().unwrap() = Some(proof);
        cookie
    }

    /// The session proof the last bootstrap exchange delivered.
    pub(crate) fn proof(&self) -> String {
        self.proof
            .lock()
            .unwrap()
            .clone()
            .expect("bootstrap delivered a proof")
    }

    /// The audit log bytes, or `None` while no event was written.
    fn audit_bytes(&self) -> Option<Vec<u8>> {
        std::fs::read(&self.audit_path).ok()
    }

    /// The session CSRF value for `nonce` under the live session key.
    pub(crate) fn csrf_for(&self, nonce: &str) -> String {
        let guard = self.state.auth.lock().unwrap();
        let session = guard.session.as_ref().expect("session established");
        compute_csrf(&session.csrf_key, nonce)
    }
}

/// Reads a successful bootstrap response: `200`, an HTML page, the session
/// cookie, and the proof from the page's data island. Returns the cookie's
/// `name=value` part and the proof.
pub(crate) async fn read_bootstrap_response(resp: axum::response::Response) -> (String, String) {
    assert_eq!(resp.status(), StatusCode::OK, "bootstrap returns its page");
    let set_cookie = resp
        .headers()
        .get(header::SET_COOKIE)
        .expect("bootstrap sets a session cookie")
        .to_str()
        .unwrap()
        .to_owned();
    let bytes = to_bytes(resp.into_body(), 64 * 1024).await.unwrap();
    let html = String::from_utf8(bytes.to_vec()).unwrap();
    let island = json_island(&html, "session-bootstrap-data");
    let proof = island["proof"].as_str().unwrap().to_owned();
    assert_eq!(island["next"], "/inbox");
    // Keep only the `name=value` part for the Cookie header.
    let cookie = set_cookie.split(';').next().unwrap().trim().to_owned();
    (cookie, proof)
}

/// Parses the JSON data island with element id `id` out of `html`.
fn json_island(html: &str, id: &str) -> serde_json::Value {
    let open = format!(r#"<script type="application/json" id="{id}">"#);
    let start = html.find(&open).expect("data island present") + open.len();
    let end = start + html[start..].find("</script>").unwrap();
    serde_json::from_str(&html[start..end]).unwrap()
}

fn uid() -> String {
    process_uid_for_attestation().expect("uid on test host")
}

/// One [`RecordingConsent`] completion: the witnessed nonce and the row
/// source.
pub(crate) type CompletionCall = (String, crate::decision::ConsentRowSource);

/// A consent recording that notes each completion and refuses every one
/// while `refuse` is set. While `publish` is set it publishes every kind and
/// notes whether each completion carried a verified publication handoff.
#[derive(Default)]
pub(crate) struct RecordingConsent {
    pub(crate) calls: StdMutex<Vec<CompletionCall>>,
    pub(crate) refuse: std::sync::atomic::AtomicBool,
    pub(crate) missing_record: std::sync::atomic::AtomicBool,
    pub(crate) revoked: std::sync::atomic::AtomicBool,
    pub(crate) inbox_path: Option<std::path::PathBuf>,
    pub(crate) revoked_nonces: std::collections::BTreeSet<String>,
    pub(crate) mark_inbox_calls: std::sync::atomic::AtomicUsize,
    pub(crate) revocation_calls: std::sync::atomic::AtomicUsize,
    pub(crate) origin_unavailable: std::sync::atomic::AtomicBool,
    pub(crate) origin_protected: std::sync::atomic::AtomicBool,
    pub(crate) origin_calls: std::sync::atomic::AtomicUsize,
    pub(crate) on_origin_read: Option<Box<dyn Fn(usize) + Send + Sync>>,
    pub(crate) publish: std::sync::atomic::AtomicBool,
    pub(crate) published: StdMutex<Vec<bool>>,
    pub(crate) on_complete: Option<Box<dyn Fn() + Send + Sync>>,
}
impl RecordingConsent {
    pub(crate) fn calls(&self) -> Vec<CompletionCall> {
        self.calls.lock().unwrap().clone()
    }
    pub(crate) fn published(&self) -> Vec<bool> {
        self.published.lock().unwrap().clone()
    }
}
impl crate::decision::ConsentRecording for RecordingConsent {
    fn mark_inbox(
        &self,
        views: &mut [stellar_agent_core::approval::PendingApprovalView],
    ) -> Result<(), stellar_agent_core::WalletError> {
        self.mark_inbox_calls
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        let unavailable = self
            .origin_unavailable
            .load(std::sync::atomic::Ordering::SeqCst);
        fixtures::mark_inbox_views(
            views,
            self.inbox_path.as_deref(),
            (!unavailable).then_some(&self.revoked_nonces),
        )
    }

    fn check_revocation(&self, _: &str) -> Result<(), stellar_agent_core::WalletError> {
        self.revocation_calls
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        if self.revoked.load(std::sync::atomic::Ordering::SeqCst) {
            return Err(stellar_agent_core::WalletError::Approval(
                stellar_agent_core::ApprovalFailure::revoked(),
            ));
        }
        Ok(())
    }
    fn has_protected_origin(&self, _: &str) -> Result<bool, stellar_agent_core::WalletError> {
        let read = self
            .origin_calls
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst)
            + 1;
        if let Some(on_read) = &self.on_origin_read {
            on_read(read);
        }
        if self
            .origin_unavailable
            .load(std::sync::atomic::Ordering::SeqCst)
        {
            return Err(stellar_agent_core::WalletError::Approval(
                stellar_agent_core::ApprovalFailure::PresencePolicyUnavailable,
            ));
        }
        Ok(self
            .origin_protected
            .load(std::sync::atomic::Ordering::SeqCst))
    }

    fn precheck(
        &self,
        _: &PendingApproval,
    ) -> Result<
        Option<stellar_agent_core::audit_log::EvidenceReservation>,
        stellar_agent_core::error::WalletError,
    > {
        if self
            .missing_record
            .load(std::sync::atomic::Ordering::SeqCst)
        {
            return Err(stellar_agent_core::error::WalletError::Approval(
                stellar_agent_core::ApprovalFailure::NotFound {
                    detail: "no durable approval record for that approval ID".to_owned(),
                },
            ));
        }
        Ok(None)
    }

    fn publishes(&self, _: stellar_agent_core::approval::witness::ApprovedKind) -> bool {
        self.publish.load(std::sync::atomic::Ordering::SeqCst)
    }

    fn complete(
        &self,
        consent: crate::decision::VerifiedConsent,
        row: crate::decision::ConsentRowSource,
    ) -> Result<(), stellar_agent_core::error::WalletError> {
        if let Some(on_complete) = &self.on_complete {
            on_complete();
        }
        self.published
            .lock()
            .unwrap()
            .push(consent.publication.is_some());
        self.calls
            .lock()
            .unwrap()
            .push((consent.witness.nonce().to_owned(), row));
        if self.refuse.load(std::sync::atomic::Ordering::SeqCst) {
            return Err(stellar_agent_core::error::WalletError::Approval(
                stellar_agent_core::ApprovalFailure::PresenceUnavailable,
            ));
        }
        Ok(())
    }
}

/// Counts the lookups of one record, which is pending until its first
/// revocation.
pub(crate) struct CountingRevocations {
    pub(crate) calls: std::sync::atomic::AtomicUsize,
    revoked: std::sync::atomic::AtomicBool,
}
impl CountingRevocations {
    pub(crate) fn new() -> Self {
        Self {
            calls: std::sync::atomic::AtomicUsize::new(0),
            revoked: std::sync::atomic::AtomicBool::new(false),
        }
    }
}
impl crate::decision::RevocationAccess for CountingRevocations {
    fn lookup(
        &self,
        _: &str,
    ) -> Result<crate::decision::RevocationView, crate::decision::RevocationFailure> {
        use std::sync::atomic::Ordering::SeqCst;
        self.calls.fetch_add(1, SeqCst);
        let revoked = self.revoked.load(SeqCst);
        Ok(crate::decision::RevocationView {
            business_id: None,
            state: if revoked { "revoked" } else { "pending" }.to_owned(),
            expired: false,
            waiting_expires_at_ms: u64::MAX,
            execution_expires_at_ms: None,
            consent_at_ms: None,
            revoked_at_ms: revoked.then_some(1),
            closed_at_ms: None,
            audit_row: None,
        })
    }
    fn revoke(
        &self,
        nonce: &str,
        _: stellar_agent_core::approval::Surface,
        _: Option<&str>,
    ) -> Result<crate::decision::RevocationView, crate::decision::RevocationFailure> {
        self.revoked
            .store(true, std::sync::atomic::Ordering::SeqCst);
        self.lookup(nonce)
    }
}

#[tokio::test]
#[serial]
async fn revocation_control_matches_record_eligibility() {
    const BLOCKED: &str = "Blocked. This request can no longer be approved.";
    let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
    let _storage_home =
        stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
    let mut h = Harness::new("revoke-controls");
    // A standard profile has a durable record only from the time when it was
    // protected, so the record has a protected origin.
    let consent = Arc::new(RecordingConsent {
        origin_protected: true.into(),
        ..RecordingConsent::default()
    });
    let ctx = Arc::try_unwrap(h.state.ctx).ok().unwrap();
    h.state.ctx = Arc::new(
        ctx.with_revocation_access(Arc::new(CountingRevocations::new()))
            .with_consent_recording(consent.clone()),
    );
    let cookie = h.bootstrap().await;
    let page = async |nonce: &str| {
        let response = h
            .router()
            .oneshot(
                Request::builder()
                    .uri(format!("/approval/{nonce}"))
                    .header("host", HOST)
                    .header("cookie", &cookie)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        String::from_utf8(
            axum::body::to_bytes(response.into_body(), usize::MAX)
                .await
                .unwrap()
                .to_vec(),
        )
        .unwrap()
    };
    let mut open_page = None;
    for eligible in [true, false] {
        let mut entry = payment_entry(DEFAULT_TTL_MS);
        if !eligible {
            entry.process_uid = "4294967294".to_owned();
        }
        let nonce = h.insert(entry);
        let html = page(&nonce).await;
        assert!(html.contains(r#"id="reject-btn""#));
        for marker in [
            "id=\"revoke-btn\" type=\"button\">Block this request</button>",
            r#"<p id="revoke-note">Reject and Block both refuse this request. Block also closes its record in the wallet, so that it can never be approved. Nothing is approved yet.</p>"#,
            "id=\"revoke-data\"",
            "/static/revoke.js",
            "/static/revoke.css",
        ] {
            assert_eq!(html.contains(marker), eligible, "{marker}");
        }
        assert!(!html.contains(BLOCKED), "{html}");
        open_page.get_or_insert((nonce, html));
    }
    // A page that was open before the block can still post. A repeated block
    // answers as the first one, an approve is refused, and a rejection works.
    let (nonce, html) = open_page.unwrap();
    let island = json_island(&html, "approval-data");
    let approve = serde_json::json!({ "view_digest": island["view_digest"] });
    for (action, body, status, answer) in [
        (
            "revoke",
            None,
            200,
            serde_json::json!({ "message": BLOCKED }),
        ),
        (
            "revoke",
            None,
            200,
            serde_json::json!({ "message": BLOCKED }),
        ),
        (
            "approve",
            Some(approve),
            503,
            serde_json::json!({ "error": "approval.presence_policy_unavailable" }),
        ),
        (
            "reject",
            None,
            200,
            serde_json::json!({ "status": "rejected" }),
        ),
    ] {
        let request = Request::builder()
            .method("POST")
            .uri(format!("/approval/{nonce}/{action}"))
            .header("host", HOST)
            .header("origin", ORIGIN)
            .header("cookie", &cookie)
            .header("content-type", "application/json")
            .header("x-stellar-approval-csrf", island["csrf"].as_str().unwrap())
            .header("x-session-proof", h.proof())
            .body(body.map_or_else(Body::empty, |body| Body::from(body.to_string())))
            .unwrap();
        let response = h.router().oneshot(request).await.unwrap();
        assert_eq!(response.status(), status, "{action}");
        let body = body_json(response).await;
        for (field, value) in answer.as_object().unwrap() {
            assert_eq!(&body[field], value, "{action}: {body}");
        }
        if action != "reject" {
            let html = page(&nonce).await;
            for shown in ["<h1>Request blocked</h1>", BLOCKED] {
                assert!(html.contains(shown), "{shown}: {html}");
            }
            assert!(!html.contains("<button"), "{html}");
            assert!(!html.contains("revoke-note"), "{html}");
        }
    }
    assert!(
        consent.calls().is_empty(),
        "no durable consent is completed"
    );
    for (path, content) in [
        ("/static/revoke.js", crate::web::REVOKE_JS),
        ("/static/revoke.css", crate::web::REVOKE_CSS),
    ] {
        let response = h
            .router()
            .oneshot(
                Request::builder()
                    .uri(path)
                    .header("host", HOST)
                    .header("cookie", &cookie)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(
            axum::body::to_bytes(response.into_body(), usize::MAX)
                .await
                .unwrap()
                .as_ref(),
            content
        );
    }
}

#[tokio::test]
#[serial]
async fn revocation_authentication_matrix() {
    let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
    let _storage_home =
        stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
    use std::sync::atomic::Ordering;
    let mut h = Harness::new("revoke-auth");
    let access = Arc::new(CountingRevocations::new());
    let ctx = Arc::try_unwrap(h.state.ctx).ok().unwrap();
    h.state.ctx = Arc::new(ctx.with_revocation_access(access.clone()));
    let nonce = h.insert(payment_entry(DEFAULT_TTL_MS));
    let cookie = h.bootstrap().await;
    let csrf = h.csrf_for(&nonce);
    let before = std::fs::read(&h.store_path).unwrap();
    for omitted in ["cookie", "x-stellar-approval-csrf", "x-session-proof"] {
        for invalid in [false, true] {
            let mut request = Request::builder()
                .method("POST")
                .uri(format!("/approval/{nonce}/revoke"))
                .header("host", HOST)
                .header("origin", ORIGIN);
            for (name, value) in [
                ("cookie", cookie.clone()),
                ("x-stellar-approval-csrf", csrf.clone()),
                ("x-session-proof", h.proof()),
            ] {
                if name != omitted {
                    request = request.header(name, value);
                } else if invalid {
                    request = request.header(name, "invalid");
                }
            }
            let response = h
                .router()
                .oneshot(request.body(Body::empty()).unwrap())
                .await
                .unwrap();
            assert_eq!(
                response.status(),
                if omitted == "cookie" {
                    StatusCode::NOT_FOUND
                } else {
                    StatusCode::FORBIDDEN
                }
            );
            assert_eq!(access.calls.load(Ordering::SeqCst), 0);
            assert_eq!(std::fs::read(&h.store_path).unwrap(), before);
        }
    }
    let request = Request::builder()
        .method("POST")
        .uri(format!("/approval/{nonce}/revoke"))
        .header("host", HOST)
        .header("origin", ORIGIN)
        .header("cookie", &cookie)
        .header("x-stellar-approval-csrf", csrf)
        .header("x-session-proof", h.proof())
        .body(Body::empty())
        .unwrap();
    assert_eq!(
        body_json(h.router().oneshot(request).await.unwrap()).await["view"]["state"],
        "revoked"
    );
    assert_eq!(access.calls.load(Ordering::SeqCst), 2);
    assert_eq!(std::fs::read(&h.store_path).unwrap(), before);
}

/// SHA-256 of each page fragment and asset, rendered from fixed
/// inputs.
pub(crate) fn unaffected_outputs() -> Vec<(&'static str, String)> {
    use sha2::{Digest as _, Sha256};
    let hash = |bytes: &[u8]| stellar_agent_core::hex::encode(&Sha256::digest(bytes));
    const NOW: u64 = 1_700_000_000_000;
    let dir = TempDir::new().unwrap();
    let mut entry = fixtures::payment_pending(
        SOURCE_G,
        DEST_G,
        "XLM",
        10,
        Some("memo"),
        100,
        7,
        "1000".to_owned(),
        600_000,
    );
    entry.approval_nonce = "AAAAAAAAAAAAAAAAAAAAAA".to_owned();
    entry.created_at_unix_ms = NOW;
    entry.expires_at_unix_ms = NOW + 600_000;
    let mut store = PendingApprovalStore::open(dir.path().join("base.toml")).unwrap();
    store.insert(entry, NOW).unwrap();
    let view = store.snapshot(NOW).remove(0);
    let profile = stellar_agent_core::profile::schema::Profile::builder_mainnet_named(
        "base",
        "https://rpc.example.invalid",
        "base-signer",
        "default",
        "base-nonce",
        "default",
    )
    .build();
    let mut context = stellar_agent_core::approval::ApprovalContext::from_profile("base", &profile);
    context.endpoint_host = "rpc.example.invalid".to_owned();
    context.signer_account = Some(SOURCE_G.to_owned());
    let identity = PageIdentity::neutral();
    let data = serde_json::json!({
        "nonce": view.approval_nonce, "csrf": "00", "consent_view_digest": "11",
        "storageKey": "key", "mode": "inbox",
    });
    let base = |memo: serde_json::Value| {
        serde_json::json!({
            "chain_id": "stellar:mainnet",
            "source": SOURCE_G,
            "policy_digest": "11".repeat(32),
            "fee_bound_stroops": "300",
            "memo": memo,
        })
    };
    let trustline = |limit: &str| {
        serde_json::json!({"base": base(serde_json::json!("none")), "payload": {"trustline": {
            "issuer": "GA5ZSEJYB37JRC5AVCIA5MOP4RHTM335X2KGX3IHOJAPP5RE34K4KZVN",
            "code": "USDC", "limit_stroops": limit,
        }}})
    };
    let intents: Vec<_> = [
        serde_json::json!({"base": base(serde_json::json!({"text": "<b>&\"x"})), "payload": {"pay": {
            "destination": DEST_G, "asset": "native", "amount_stroops": "25000000",
        }}}),
        trustline("0"),
        trustline("9223372036854775807"),
        serde_json::json!({"base": base(serde_json::json!({"id": "7"})), "payload": {"claim": {
            "balance_id": format!("00000000{}", "0b".repeat(32)),
            "asset": {"issued": {
                "code": "USDC", "issuer": "GBBD47IF6LWK7P7MDEVSCWR7DPUWV3NY3DTQEVFL4NAT4AQH3ZLLFLA5",
            }},
            "amount_stroops": "1", "claimant": SOURCE_G,
        }}}),
    ]
    .into_iter()
    .map(|value| {
        let intent: stellar_agent_core::approval::ClassicIntent =
            serde_json::from_value(value).unwrap();
        stellar_agent_core::approval::IntentView::new(&intent)
    })
    .collect();
    vec![
        (
            "summary",
            hash(crate::templates::render_summary_html(&view).as_bytes()),
        ),
        (
            "context",
            hash(crate::templates::render_context_header_html(&context).as_bytes()),
        ),
        (
            "detail",
            hash(
                crate::templates::render_detail_page(
                    &view,
                    &context,
                    "00",
                    "11",
                    &crate::ConsentState::NotSettled,
                    None,
                    &identity,
                )
                .as_bytes(),
            ),
        ),
        (
            "consent",
            hash(
                crate::templates::render_presence_consent_page(
                    &view,
                    &context,
                    &data,
                    None,
                    None,
                    None,
                    crate::templates::ConsentPageMode::Inbox,
                    &identity,
                )
                .as_bytes(),
            ),
        ),
        (
            "intent_pay",
            hash(
                crate::templates::render_intent_html(&view.approval_nonce, &intents[0], None)
                    .as_bytes(),
            ),
        ),
        (
            "intent_trustline",
            hash(
                crate::templates::render_intent_html(&view.approval_nonce, &intents[1], None)
                    .as_bytes(),
            ),
        ),
        (
            "intent_unlimited",
            hash(
                crate::templates::render_intent_html(&view.approval_nonce, &intents[2], None)
                    .as_bytes(),
            ),
        ),
        (
            "intent_claim",
            hash(
                crate::templates::render_intent_html(&view.approval_nonce, &intents[3], None)
                    .as_bytes(),
            ),
        ),
        (
            "consent_intent",
            hash(
                crate::templates::render_presence_consent_page(
                    &view,
                    &context,
                    &data,
                    Some("ab12"),
                    Some(&intents[0]),
                    None,
                    crate::templates::ConsentPageMode::Inbox,
                    &identity,
                )
                .as_bytes(),
            ),
        ),
        ("app.js", hash(crate::web::APP_JS)),
        ("app_shared.js", hash(crate::web::APP_SHARED_JS)),
        (
            "mainnet-presence.js",
            hash(include_bytes!("web/presence.js")),
        ),
    ]
}

/// The pinned digests of [`unaffected_outputs`] from fixed rendering inputs. A
/// change of a page or a script changes its digest here, so it is never
/// unintended.
const BASE_OUTPUTS: &[(&str, &str)] = &[
    (
        "summary",
        "013664384217e5817d46dbb789e7309aab42c7574a33aa9e61ce9f8221a27aba",
    ),
    (
        "context",
        "8248314bbad2eba5d026d559772dbba2590287227c32f6d83aa8dd0b41a9b9d2",
    ),
    (
        "detail",
        "32247686e83f9efcca730d4d86312960e0c37cf1f034d564002da2d39abd076b",
    ),
    (
        "consent",
        "0876b17f1173ce967be13f739d5f96bfc552f9b49b41188411853fb4e96938f1",
    ),
    (
        "intent_pay",
        "4e0863867835a3b4a5ba585c386cbab592a473aaa8e63f879531f5aafd4346f0",
    ),
    (
        "intent_trustline",
        "4dbfea5b149b1b54f1cf7a57d990a44de0706c465ac681d8cd126228bb0a1dce",
    ),
    (
        "intent_unlimited",
        "eb6867c66104840362b153e3f790f64497947614096d5402a3eee20153aeb38e",
    ),
    (
        "intent_claim",
        "c1757ba9f20da25bfdb92a231c9fe8d2ae43a7164d6088d7888491f28db2f486",
    ),
    (
        "consent_intent",
        "7960e205ddd5cc8adf28e25e0b9ef693c77b11cc377356ca0c6c63ea87bfb7d0",
    ),
    (
        "app.js",
        "d9e5a19d51685af8cd6d1cbdfaa7223ebf733d566acad3c9b1153fbf73d5dccd",
    ),
    (
        "app_shared.js",
        "a30ca3d09ea31072f8a959d3bb2c0f4ca0d2250f5c85c3d21a0aa34fa614e0dd",
    ),
    (
        "mainnet-presence.js",
        "cba5641d0e52ed47858617ae4fe1e7db9d16fb2c6ccca7d29d7deee2b8b0867b",
    ),
];

#[test]
#[serial_test::serial]
fn unaffected_approval_outputs_keep_base_bytes() {
    let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
    let _storage_home =
        stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
    let outputs = unaffected_outputs();
    assert_eq!(outputs.len(), BASE_OUTPUTS.len());
    for ((label, digest), (base_label, base)) in outputs.iter().zip(BASE_OUTPUTS) {
        assert_eq!(
            (*label, digest.as_str()),
            (*base_label, *base),
            "{outputs:?}"
        );
    }
}

fn payment_entry(ttl_ms: u64) -> PendingApproval {
    fixtures::payment_pending(
        SOURCE_G,
        DEST_G,
        "XLM",
        2_500_000,
        None,
        100,
        1_234_567,
        uid(),
        ttl_ms,
    )
}

/// Asserts that `answer` reports a recorded approval and shows its owner the
/// next step, without the attestation.
fn assert_names_the_next_step(answer: &serde_json::Value) {
    assert_eq!(answer["status"], "attested", "{answer}");
    assert_eq!(
        answer["message"],
        stellar_agent_core::approval::APPROVED_MESSAGE
    );
    assert!(answer.get("attestation").is_none(), "{answer}");
}

async fn body_json(resp: axum::response::Response) -> serde_json::Value {
    let bytes = to_bytes(resp.into_body(), 64 * 1024).await.unwrap();
    serde_json::from_slice(&bytes).unwrap()
}

// ─────────────────────────────────────────────────────────────────────────────
// Bootstrap + session
// ─────────────────────────────────────────────────────────────────────────────

#[tokio::test]
#[serial]
async fn bootstrap_is_single_use() {
    let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
    let _storage_home =
        stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
    let h = Harness::new("bootstrap-single");
    let cookie = h.bootstrap().await;
    assert!(cookie.starts_with("stellar_agent_approval_session_"));

    // Second attempt with the same token must 404.
    let req = Request::builder()
        .uri(format!("/bootstrap/{}", h.bootstrap_hex))
        .header(header::HOST, HOST)
        .body(Body::empty())
        .unwrap();
    let resp = h.router().oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::NOT_FOUND);

    // Garbage token also 404.
    let req = Request::builder()
        .uri("/bootstrap/deadbeef")
        .header(header::HOST, HOST)
        .body(Body::empty())
        .unwrap();
    let resp = h.router().oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::NOT_FOUND);
}

#[tokio::test]
#[serial]
async fn protected_route_without_cookie_is_404() {
    let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
    let _storage_home =
        stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
    let h = Harness::new("no-cookie");
    let req = Request::builder()
        .uri("/pending.json")
        .header(header::HOST, HOST)
        .body(Body::empty())
        .unwrap();
    let resp = h.router().oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::NOT_FOUND);
}

/// A request for another host is refused, with the security headers.
#[tokio::test]
#[serial]
async fn wrong_host_is_421() {
    let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
    let _storage_home =
        stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
    let h = Harness::new("wrong-host");
    let req = Request::builder()
        .uri("/inbox")
        .header(header::HOST, "evil.example:8080")
        .body(Body::empty())
        .unwrap();
    let resp = h.router().oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::MISDIRECTED_REQUEST);
    stellar_agent_loopback_http::security_headers::assert_security_headers(resp.headers());
}

// ─────────────────────────────────────────────────────────────────────────────
// Origin + CSRF on POST
// ─────────────────────────────────────────────────────────────────────────────

#[tokio::test]
#[serial]
async fn post_without_origin_is_403() {
    let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
    let _storage_home =
        stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
    let h = Harness::new("no-origin");
    let cookie = h.bootstrap().await;
    let nonce = h.insert(payment_entry(DEFAULT_TTL_MS));
    let csrf = h.csrf_for(&nonce);

    let req = Request::builder()
        .method("POST")
        .uri(format!("/approval/{nonce}/approve"))
        .header(header::HOST, HOST)
        .header(header::COOKIE, &cookie)
        .header("x-stellar-approval-csrf", csrf)
        .header("x-session-proof", h.proof())
        .body(h.view_digest_body(&nonce))
        .unwrap();
    let resp = h.router().oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);
}

#[tokio::test]
#[serial]
async fn post_with_missing_or_wrong_csrf_is_403_and_does_not_mutate() {
    let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
    let _storage_home =
        stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
    let h = Harness::new("bad-csrf");
    let cookie = h.bootstrap().await;
    let nonce = h.insert(payment_entry(DEFAULT_TTL_MS));

    // Missing CSRF header.
    let req = Request::builder()
        .method("POST")
        .uri(format!("/approval/{nonce}/approve"))
        .header(header::HOST, HOST)
        .header(header::ORIGIN, ORIGIN)
        .header(header::COOKIE, &cookie)
        .body(h.view_digest_body(&nonce))
        .unwrap();
    let resp = h.router().oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);

    // Wrong CSRF value.
    let req = Request::builder()
        .method("POST")
        .uri(format!("/approval/{nonce}/reject"))
        .header(header::HOST, HOST)
        .header(header::ORIGIN, ORIGIN)
        .header(header::COOKIE, &cookie)
        .header("x-stellar-approval-csrf", "00".repeat(32))
        .header("x-session-proof", h.proof())
        .body(Body::empty())
        .unwrap();
    let resp = h.router().oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);

    // The entry must be untouched: still pending, not attested, not rejected.
    let store = PendingApprovalStore::open(h.store_path.clone()).unwrap();
    let entry = store.get(&nonce).expect("entry still present");
    assert!(matches!(entry.kind, ApprovalKind::PaymentSimulated { .. }));
    assert!(entry.attestation_blob_b64.is_none());
}

// ─────────────────────────────────────────────────────────────────────────────
// Approve / reject happy paths
// ─────────────────────────────────────────────────────────────────────────────

#[tokio::test]
#[serial]
async fn approve_payment_mints_verifiable_attestation() {
    let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
    let _storage_home =
        stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
    let h = Harness::new("approve-ok");
    let cookie = h.bootstrap().await;
    let entry = payment_entry(DEFAULT_TTL_MS);
    let process_uid = entry.process_uid.clone();
    let envelope_sha256_hex = match &entry.kind {
        ApprovalKind::PaymentSimulated {
            envelope_sha256_hex,
            ..
        } => envelope_sha256_hex.clone(),
        _ => unreachable!(),
    };
    let attested = entry.clone();
    let nonce = h.insert(entry);
    let csrf = h.csrf_for(&nonce);

    let req = Request::builder()
        .method("POST")
        .uri(format!("/approval/{nonce}/approve"))
        .header(header::HOST, HOST)
        .header(header::ORIGIN, ORIGIN)
        .header(header::COOKIE, &cookie)
        .header("x-stellar-approval-csrf", csrf)
        .header("x-session-proof", h.proof())
        .body(h.view_digest_body(&nonce))
        .unwrap();
    let resp = h.router().oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let json = body_json(resp).await;
    assert_names_the_next_step(&json);

    let sha = decode_sha256_hex(&envelope_sha256_hex).unwrap();
    let expected = compute_attestation_v4(
        &h.raw_key,
        &h.state.ctx.context.binding(),
        &nonce,
        &sha,
        &process_uid,
        &attested.attested_lifetime(),
        &AttestedApprover::Local,
    );
    let store = PendingApprovalStore::open(h.state.ctx.store_path.clone()).unwrap();
    let persisted = store.get(&nonce).unwrap().clone();
    drop(store);
    let blob = persisted.decoded_attestation_blob().unwrap();
    assert_eq!(blob, expected);
    assert!(persisted.attested_approver == Some(AttestedApprover::Local));
    assert!(verify_attestation(
        &h.raw_key,
        &h.state.ctx.context.binding(),
        &nonce,
        &sha,
        &process_uid,
        &persisted.attestation_scope().unwrap(),
        &blob
    ));
}

#[tokio::test]
#[serial]
async fn approve_trustline_mints_verifiable_attestation() {
    let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
    let _storage_home =
        stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
    let h = Harness::new("approve-trustline");
    let cookie = h.bootstrap().await;
    let limit = None;
    let entry = PendingApproval::new_trustline_pending(
        CHANGE_TRUST_ENVELOPE.to_owned(),
        CHANGE_TRUST_ENVELOPE.as_bytes(),
        "GAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA".to_owned(),
        "USDC".to_owned(),
        "GBBD47IF6LWK7P7MDEVSCWR7DPUWV3NY3DTQEVFL4NAT4AQH3ZLLFLA5".to_owned(),
        limit,
        100,
        42,
        process_uid_for_attestation().unwrap(),
        DEFAULT_TTL_MS,
    )
    .unwrap();
    let process_uid = entry.process_uid.clone();
    let envelope_sha256_hex = match &entry.kind {
        ApprovalKind::TrustlineSimulated {
            envelope_sha256_hex,
            ..
        } => envelope_sha256_hex.clone(),
        _ => unreachable!(),
    };
    let attested = entry.clone();
    let nonce = h.insert(entry);
    let csrf = h.csrf_for(&nonce);

    let req = Request::builder()
        .method("POST")
        .uri(format!("/approval/{nonce}/approve"))
        .header(header::HOST, HOST)
        .header(header::ORIGIN, ORIGIN)
        .header(header::COOKIE, &cookie)
        .header("x-stellar-approval-csrf", csrf)
        .header("x-session-proof", h.proof())
        .body(h.view_digest_body(&nonce))
        .unwrap();
    let resp = h.router().oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let json = body_json(resp).await;
    assert_names_the_next_step(&json);

    let sha = decode_sha256_hex(&envelope_sha256_hex).unwrap();
    let expected = compute_attestation_v4(
        &h.raw_key,
        &h.state.ctx.context.binding(),
        &nonce,
        &sha,
        &process_uid,
        &attested.attested_lifetime(),
        &AttestedApprover::Local,
    );
    let store = PendingApprovalStore::open(h.state.ctx.store_path.clone()).unwrap();
    let persisted = store.get(&nonce).unwrap().clone();
    drop(store);
    let blob = persisted.decoded_attestation_blob().unwrap();
    assert_eq!(blob, expected);
    assert!(persisted.attested_approver == Some(AttestedApprover::Local));
    assert!(verify_attestation(
        &h.raw_key,
        &h.state.ctx.context.binding(),
        &nonce,
        &sha,
        &process_uid,
        &persisted.attestation_scope().unwrap(),
        &blob
    ));
    let req = Request::builder()
        .uri("/pending.json")
        .header(header::HOST, HOST)
        .header(header::COOKIE, &cookie)
        .body(Body::empty())
        .unwrap();
    let resp = h.router().oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let snapshot = body_json(resp).await;
    assert_eq!(snapshot["pending"], serde_json::json!([]));
    assert_eq!(snapshot["settled"][0]["summary"]["kind"], "trustline");
    assert_eq!(snapshot["settled"][0]["attested"], true);
}

#[tokio::test]
#[serial]
async fn reject_creates_tombstone() {
    let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
    let _storage_home =
        stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
    let h = Harness::new("reject-ok");
    let cookie = h.bootstrap().await;
    let nonce = h.insert(payment_entry(DEFAULT_TTL_MS));
    let csrf = h.csrf_for(&nonce);

    let req = Request::builder()
        .method("POST")
        .uri(format!("/approval/{nonce}/reject"))
        .header(header::HOST, HOST)
        .header(header::ORIGIN, ORIGIN)
        .header(header::COOKIE, &cookie)
        .header("x-stellar-approval-csrf", csrf)
        .header("x-session-proof", h.proof())
        .body(Body::empty())
        .unwrap();
    let resp = h.router().oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(body_json(resp).await["status"], "rejected");

    let store = PendingApprovalStore::open(h.store_path.clone()).unwrap();
    let entry = store.get(&nonce).expect("tombstone present");
    assert!(matches!(entry.kind, ApprovalKind::Rejected { .. }));
}

#[tokio::test]
#[serial]
async fn second_approve_is_idempotent_already_resolved() {
    let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
    let _storage_home =
        stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
    let h = Harness::new("reshow");
    let cookie = h.bootstrap().await;
    let nonce = h.insert(payment_entry(DEFAULT_TTL_MS));
    let csrf = h.csrf_for(&nonce);

    let mk = || {
        Request::builder()
            .method("POST")
            .uri(format!("/approval/{nonce}/approve"))
            .header(header::HOST, HOST)
            .header(header::ORIGIN, ORIGIN)
            .header(header::COOKIE, &cookie)
            .header("x-stellar-approval-csrf", &csrf)
            .header("x-session-proof", h.proof())
            .body(h.view_digest_body(&nonce))
            .unwrap()
    };

    let first = h.router().oneshot(mk()).await.unwrap();
    assert_names_the_next_step(&body_json(first).await);

    let second = h.router().oneshot(mk()).await.unwrap();
    assert_eq!(second.status(), StatusCode::OK);
    assert_eq!(
        body_json(second).await,
        serde_json::json!({
            "status": "already_resolved",
            "message": stellar_agent_core::approval::APPROVED_MESSAGE,
        })
    );
}

/// A repeated decision on a rejected and on a used entry names neither a next
/// step nor an attestation, although the used entry keeps its record.
#[tokio::test]
#[serial]
async fn a_repeated_decision_on_a_closed_entry_shows_no_approval() {
    use stellar_agent_core::approval::ConsumedOutcome;
    let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
    let _storage_home =
        stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
    let h = Harness::new("closed-entry");
    let cookie = h.bootstrap().await;
    for closed in ["rejected", "used"] {
        let nonce = h.insert(payment_entry(DEFAULT_TTL_MS));
        let digest = digest_body(&detail_island(&h, &cookie, &nonce).await["view_digest"]);
        if closed == "rejected" {
            let answer = body_json(post_reject(&h, &cookie, &nonce).await).await;
            assert_eq!(answer["status"], "rejected", "{answer}");
        } else {
            let answer = post_approve(&h, &cookie, &nonce, digest.clone()).await;
            assert_names_the_next_step(&body_json(answer).await);
            assert!(
                PendingApprovalStore::open(h.store_path.clone())
                    .unwrap()
                    .consume(&nonce, &"ab".repeat(32), ConsumedOutcome::Confirmed)
                    .unwrap()
            );
        }
        for response in [
            post_approve(&h, &cookie, &nonce, digest).await,
            post_reject(&h, &cookie, &nonce).await,
        ] {
            assert_eq!(
                body_json(response).await,
                serde_json::json!({
                    "status": "already_resolved",
                    "message": "This request is no longer open.",
                }),
                "{closed}"
            );
        }
    }
}

#[tokio::test]
#[serial]
async fn approve_expired_entry_reports_expired() {
    let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
    let _storage_home =
        stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
    let h = Harness::new("expired");
    let cookie = h.bootstrap().await;
    let nonce = h.insert(payment_entry(1));
    let csrf = h.csrf_for(&nonce);
    std::thread::sleep(std::time::Duration::from_millis(5));

    let req = Request::builder()
        .method("POST")
        .uri(format!("/approval/{nonce}/approve"))
        .header(header::HOST, HOST)
        .header(header::ORIGIN, ORIGIN)
        .header(header::COOKIE, &cookie)
        .header("x-stellar-approval-csrf", csrf)
        .header("x-session-proof", h.proof())
        .body(h.view_digest_body(&nonce))
        .unwrap();
    let resp = h.router().oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(body_json(resp).await["status"], "expired");

    let store = PendingApprovalStore::open(h.store_path.clone()).unwrap();
    assert!(store.get(&nonce).unwrap().attestation_blob_b64.is_none());
}

#[tokio::test]
#[serial]
async fn approve_foreign_process_uid_reports_user_mismatch() {
    let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
    let _storage_home =
        stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
    let h = Harness::new("approve-mismatch");
    let cookie = h.bootstrap().await;
    let entry = fixtures::payment_pending(
        SOURCE_G,
        DEST_G,
        "XLM",
        2_500_000,
        None,
        100,
        1_234_567,
        "99999999".to_owned(),
        DEFAULT_TTL_MS,
    );
    let nonce = h.insert(entry);
    let csrf = h.csrf_for(&nonce);

    let req = Request::builder()
        .method("POST")
        .uri(format!("/approval/{nonce}/approve"))
        .header(header::HOST, HOST)
        .header(header::ORIGIN, ORIGIN)
        .header(header::COOKIE, &cookie)
        .header("x-stellar-approval-csrf", csrf)
        .header("x-session-proof", h.proof())
        .body(h.view_digest_body(&nonce))
        .unwrap();
    let resp = h.router().oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let json = body_json(resp).await;
    assert_eq!(json["status"], "user_mismatch");
    assert!(json["message"].as_str().unwrap().contains("OS user"));

    let store = PendingApprovalStore::open(h.store_path.clone()).unwrap();
    assert!(store.get(&nonce).unwrap().attestation_blob_b64.is_none());
}

#[tokio::test]
#[serial]
async fn reject_foreign_process_uid_reports_user_mismatch() {
    let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
    let _storage_home =
        stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
    let h = Harness::new("reject-mismatch");
    let cookie = h.bootstrap().await;
    let entry = fixtures::payment_pending(
        SOURCE_G,
        DEST_G,
        "XLM",
        2_500_000,
        None,
        100,
        1_234_567,
        "99999999".to_owned(),
        DEFAULT_TTL_MS,
    );
    let nonce = h.insert(entry);
    let csrf = h.csrf_for(&nonce);

    let req = Request::builder()
        .method("POST")
        .uri(format!("/approval/{nonce}/reject"))
        .header(header::HOST, HOST)
        .header(header::ORIGIN, ORIGIN)
        .header(header::COOKIE, &cookie)
        .header("x-stellar-approval-csrf", csrf)
        .header("x-session-proof", h.proof())
        .body(Body::empty())
        .unwrap();
    let resp = h.router().oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(body_json(resp).await["status"], "user_mismatch");

    let store = PendingApprovalStore::open(h.store_path.clone()).unwrap();
    let entry = store.get(&nonce).unwrap();
    assert!(
        !matches!(entry.kind, ApprovalKind::Rejected { .. }),
        "a foreign-uid caller must not be able to reject this entry"
    );
}

// ─────────────────────────────────────────────────────────────────────────────
// pending.json + detail
// ─────────────────────────────────────────────────────────────────────────────

#[tokio::test]
#[serial]
async fn pending_json_reports_shape() {
    let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
    let _storage_home =
        stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
    let h = Harness::new("pending-json");
    let cookie = h.bootstrap().await;
    h.insert(payment_entry(DEFAULT_TTL_MS));

    let req = Request::builder()
        .uri("/pending.json")
        .header(header::HOST, HOST)
        .header(header::COOKIE, &cookie)
        .body(Body::empty())
        .unwrap();
    let resp = h.router().oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let json = body_json(resp).await;
    assert!(json["pending"].is_array());
    assert_eq!(json["pending"].as_array().unwrap().len(), 1);
    assert_eq!(json["expired_count"], 0);
}

#[tokio::test]
#[serial]
async fn detail_page_renders_for_known_nonce() {
    let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
    let _storage_home =
        stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
    let h = Harness::new("detail");
    let cookie = h.bootstrap().await;
    let nonce = h.insert(payment_entry(DEFAULT_TTL_MS));

    let req = Request::builder()
        .uri(format!("/approval/{nonce}"))
        .header(header::HOST, HOST)
        .header(header::COOKIE, &cookie)
        .body(Body::empty())
        .unwrap();
    let resp = h.router().oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let bytes = to_bytes(resp.into_body(), 256 * 1024).await.unwrap();
    let html = std::str::from_utf8(&bytes).unwrap();
    assert!(html.contains("Approval detail"));
    assert!(html.contains(&nonce));
    assert!(html.contains("approval-data"));
}

// ─────────────────────────────────────────────────────────────────────────────
// Busy + body cap
// ─────────────────────────────────────────────────────────────────────────────

#[tokio::test]
#[serial]
async fn approve_when_store_locked_returns_503_busy() {
    let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
    let _storage_home =
        stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
    let h = Harness::new("busy");
    let cookie = h.bootstrap().await;
    let nonce = h.insert(payment_entry(DEFAULT_TTL_MS));
    let csrf = h.csrf_for(&nonce);
    let body = h.view_digest_body(&nonce);

    // Hold the store lock for the whole request so open_with_retry exhausts.
    let _holder = PendingApprovalStore::open(h.store_path.clone()).unwrap();

    let req = Request::builder()
        .method("POST")
        .uri(format!("/approval/{nonce}/approve"))
        .header(header::HOST, HOST)
        .header(header::ORIGIN, ORIGIN)
        .header(header::COOKIE, &cookie)
        .header("x-stellar-approval-csrf", csrf)
        .header("x-session-proof", h.proof())
        .body(body)
        .unwrap();
    let resp = h.router().oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::SERVICE_UNAVAILABLE);
    let json = body_json(resp).await;
    assert_eq!(json["error"], "store_busy");
    assert_eq!(json["message"], crate::STORE_BUSY_MESSAGE);
    assert_eq!(json["retriable"], true);
}

// ─────────────────────────────────────────────────────────────────────────────
// start_serve bind guards
// ─────────────────────────────────────────────────────────────────────────────

/// The profile builder resolves its default paths in the test home.
pub(crate) fn context_for(dir: &TempDir) -> DecisionContext {
    let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(dir.path());
    let store_path = dir.path().join("default.toml");
    let audit = dir.path().join("audit.log");
    let audit_writer = Arc::new(StdMutex::new(AuditWriter::open(audit, None).unwrap()));
    DecisionContext::new(
        stellar_agent_core::approval::ApprovalContext::from_profile(
            "ui-bind-test",
            &stellar_agent_core::profile::schema::Profile::builder_testnet(
                "svc", "default", "nonce", "default",
            )
            .build(),
        ),
        store_path,
        KeyringEntryRef::new("stellar-agent-attestation-ui-bind", "default"),
        stellar_agent_core::profile::owner_key::OwnerKeyContext::for_profile_name("ui-test"),
        crate::decision::shared_writer(audit_writer),
        None,
    )
}

fn config_for(bind_addr: SocketAddr, dir: &TempDir) -> ServeConfig {
    let ctx = context_for(dir);
    let (tx, _rx) = tokio::sync::mpsc::unbounded_channel::<usize>();
    ServeConfig::new(bind_addr, ctx, tx, false)
}

#[tokio::test]
#[serial_test::serial]
async fn start_serve_rejects_non_loopback_bind() {
    let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
    let _storage_home =
        stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
    let dir = TempDir::new().unwrap();
    let config = config_for("0.0.0.0:0".parse().unwrap(), &dir);
    let err = start_serve(config).await.unwrap_err();
    assert!(matches!(err, ServeStartError::NonLoopbackBind { .. }));
}

#[tokio::test]
#[serial_test::serial]
async fn start_serve_bind_conflict_is_clean_error() {
    let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
    let _storage_home =
        stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
    let dir = TempDir::new().unwrap();
    // Occupy a loopback port, then ask the server to bind the same one.
    let occupier = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = occupier.local_addr().unwrap().port();
    let config = config_for(format!("127.0.0.1:{port}").parse().unwrap(), &dir);
    let err = start_serve(config).await.unwrap_err();
    assert!(matches!(err, ServeStartError::Bind { .. }));
}

/// Exercises `start_serve` end-to-end against a real `127.0.0.1:0` bind: the
/// `ServeHandle` accessors, a real TCP connection through `axum::serve` (not
/// the in-process `tower::ServiceExt::oneshot` harness used everywhere else in
/// this file), and a clean `shutdown()` of both the server and watcher tasks.
#[tokio::test]
#[serial]
async fn start_serve_end_to_end_over_real_tcp_bind() {
    let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
    let _storage_home =
        stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
    stellar_agent_test_support::keyring_mock::install().unwrap();
    let dir = TempDir::new().unwrap();
    let config = config_for("127.0.0.1:0".parse().unwrap(), &dir);

    let handle = start_serve(config)
        .await
        .expect("start_serve must succeed on a fresh loopback bind");

    let local = handle.local_addr();
    assert!(local.ip().is_loopback());
    assert_ne!(local.port(), 0, "the OS must assign a concrete port");

    let debug_repr = format!("{handle:?}");
    assert!(debug_repr.contains("ServeHandle"));
    assert!(debug_repr.contains(&local.to_string()));

    let token_hex = handle.bootstrap_token_hex().to_owned();
    assert_eq!(token_hex.len(), 64);
    assert!(token_hex.bytes().all(|b| b.is_ascii_hexdigit()));
    assert_eq!(
        handle.bootstrap_url(),
        format!("http://127.0.0.1:{}/bootstrap/{token_hex}", local.port())
    );

    // A real socket request — exercises `axum::serve` / `TcpListener` inside
    // `start_serve`, not just the router the oneshot harness builds directly.
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
    let mut stream = tokio::net::TcpStream::connect(local)
        .await
        .expect("connect to the real bound listener");
    let request = format!(
        "GET /bootstrap/{token_hex} HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nConnection: close\r\n\r\n",
        local.port()
    );
    stream
        .write_all(request.as_bytes())
        .await
        .expect("write the bootstrap request");
    let mut response = Vec::new();
    stream
        .read_to_end(&mut response)
        .await
        .expect("read the bootstrap response");
    let response_text = String::from_utf8_lossy(&response);
    assert!(
        response_text.starts_with("HTTP/1.1 200"),
        "bootstrap exchange over a real socket must return its page: {response_text}"
    );
    let lower = response_text.to_ascii_lowercase();
    assert!(
        lower.contains("set-cookie: stellar_agent_approval_session_")
            && lower.contains("max-age=28800"),
        "bootstrap exchange must set the bounded session cookie: {response_text}"
    );
    assert!(
        response_text.contains(r#"id="session-bootstrap-data""#),
        "bootstrap exchange must deliver the session proof page: {response_text}"
    );

    handle
        .shutdown()
        .await
        .expect("shutdown must join both tasks cleanly");
}

/// One HTTP/1.1 request over `addr` with `host: localhost:<port>`, returning
/// the raw response text.
async fn localhost_request(addr: SocketAddr, path: &str, cookie: Option<&str>) -> String {
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
    let mut stream = tokio::net::TcpStream::connect(addr)
        .await
        .unwrap_or_else(|error| panic!("{addr} must accept: {error}"));
    let cookie = cookie.map_or_else(String::new, |value| format!("cookie: {value}\r\n"));
    let request = format!(
        "GET {path} HTTP/1.1\r\nhost: localhost:{}\r\n{cookie}connection: close\r\n\r\n",
        addr.port()
    );
    stream.write_all(request.as_bytes()).await.unwrap();
    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).await.unwrap();
    String::from_utf8_lossy(&raw).into_owned()
}

/// The mainnet inbox hands out a `localhost` URL, so it holds `127.0.0.1`
/// and `[::1]` on that port: a bootstrap exchanged over `[::1]` opens the
/// session the inbox serves over `127.0.0.1`, no other socket can bind
/// `[::1]` there, and shutdown releases both.
#[tokio::test]
#[serial]
async fn the_mainnet_inbox_binds_both_families() {
    use stellar_agent_core::approval::protected_fixtures::ProtectedConsentFixture;
    let fixture = ProtectedConsentFixture::new("inbox-pair");
    let context = DecisionContext::new(
        stellar_agent_core::approval::ApprovalContext::from_profile(
            fixture.name(),
            fixture.profile(),
        ),
        fixture.store_path(),
        fixture.profile().attestation_key_id.clone(),
        stellar_agent_core::profile::owner_key::OwnerKeyContext::for_profile(
            fixture.name(),
            fixture.profile(),
        ),
        crate::decision::shared_writer(Arc::new(StdMutex::new(fixture.audit_writer()))),
        None,
    )
    .with_presence_authority(fixture.authority());
    let (tx, _rx) = tokio::sync::mpsc::unbounded_channel::<usize>();
    let handle = start_serve(ServeConfig::new(
        "127.0.0.1:0".parse().unwrap(),
        context,
        tx,
        false,
    ))
    .await
    .unwrap();
    let port = handle.local_addr().port();
    assert_eq!(
        handle.local_addr(),
        SocketAddr::from(([127, 0, 0, 1], port))
    );
    let token = handle.bootstrap_token_hex().to_owned();
    assert_eq!(
        handle.bootstrap_url(),
        format!("http://localhost:{port}/bootstrap/{token}")
    );
    let ipv6 = SocketAddr::from((std::net::Ipv6Addr::LOCALHOST, port));
    let bootstrap = localhost_request(ipv6, &format!("/bootstrap/{token}"), None).await;
    assert!(bootstrap.starts_with("HTTP/1.1 200"), "{bootstrap}");
    let cookie = bootstrap
        .lines()
        .find_map(|line| {
            line.strip_prefix("set-cookie: ")
                .or_else(|| line.strip_prefix("Set-Cookie: "))
        })
        .and_then(|value| value.split(';').next())
        .expect("the bootstrap over [::1] sets the session cookie")
        .to_owned();
    let inbox = localhost_request(handle.local_addr(), "/inbox", Some(&cookie)).await;
    assert!(
        inbox.starts_with("HTTP/1.1 200"),
        "the session opened over [::1] is served over 127.0.0.1: {inbox}"
    );
    assert_eq!(
        std::net::TcpListener::bind(ipv6).unwrap_err().kind(),
        std::io::ErrorKind::AddrInUse
    );
    let tasks = handle.listener_tasks();
    assert_eq!(tasks.len(), 2, "one listener task per bound family");
    handle.shutdown().await.unwrap();
    for task in tasks {
        assert!(task.is_finished(), "listener stopped after shutdown");
    }
}

/// The testnet inbox hands out a `127.0.0.1` URL, the address an SSH
/// tunnel forwards, and keeps its single IPv4 listener: it starts on a port
/// another socket holds on `[::1]`, binds nothing there, and still serves
/// its bootstrap over `127.0.0.1`.
#[tokio::test]
#[serial]
async fn the_testnet_inbox_keeps_one_listener() {
    let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
    let _storage_home =
        stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
    stellar_agent_test_support::keyring_mock::install().unwrap();
    let dir = TempDir::new().unwrap();
    // Retry the actual start while IPv6 is held, without reserving and then
    // releasing an IPv4 port that another test could take.
    let mut started = None;
    for _ in 0..64 {
        let held_v6 = std::net::TcpListener::bind("[::1]:0").unwrap();
        let port = held_v6.local_addr().unwrap().port();
        match start_serve(config_for(SocketAddr::from(([127, 0, 0, 1], port)), &dir)).await {
            Ok(handle) => {
                started = Some((held_v6, port, handle));
                break;
            }
            Err(ServeStartError::Bind {
                kind: std::io::ErrorKind::AddrInUse,
                ..
            }) => {}
            Err(error) => panic!("the testnet inbox needs only 127.0.0.1: {error}"),
        }
    }
    let (held_v6, port, handle) = started.expect("an IPv4 listener alongside a held IPv6 socket");
    assert_eq!(
        handle.local_addr(),
        SocketAddr::from(([127, 0, 0, 1], port))
    );
    let token = handle.bootstrap_token_hex().to_owned();
    assert_eq!(
        handle.bootstrap_url(),
        format!("http://127.0.0.1:{port}/bootstrap/{token}")
    );
    assert_eq!(
        handle.listener_tasks().len(),
        1,
        "only IPv4 has a listener task"
    );
    let bootstrap =
        localhost_request(handle.local_addr(), &format!("/bootstrap/{token}"), None).await;
    assert!(bootstrap.starts_with("HTTP/1.1 200"), "{bootstrap}");
    handle.shutdown().await.unwrap();
    drop(held_v6);
}

#[tokio::test]
#[serial]
async fn oversized_post_body_is_rejected() {
    let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
    let _storage_home =
        stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
    let h = Harness::new("body-cap");
    // Host + Origin are valid; the body-limit layer sits before the handler, so
    // no session cookie is needed to observe the 413.
    let big = vec![0u8; crate::BODY_LIMIT_BYTES + 4096];
    let req = Request::builder()
        .method("POST")
        .uri("/approval/AAAAAAAAAAAAAAAAAAAAAA/approve")
        .header(header::HOST, HOST)
        .header(header::ORIGIN, ORIGIN)
        .header(header::CONTENT_LENGTH, big.len().to_string())
        .body(Body::from(big))
        .unwrap();
    let resp = h.router().oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::PAYLOAD_TOO_LARGE);
}

// ─────────────────────────────────────────────────────────────────────────────
// GET /inbox
// ─────────────────────────────────────────────────────────────────────────────

#[tokio::test]
#[serial]
async fn inbox_get_renders_for_authenticated_session() {
    let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
    let _storage_home =
        stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
    let h = Harness::new("inbox-ok");
    let cookie = h.bootstrap().await;
    h.insert(payment_entry(DEFAULT_TTL_MS));

    let req = Request::builder()
        .uri("/inbox")
        .header(header::HOST, HOST)
        .header(header::COOKIE, &cookie)
        .body(Body::empty())
        .unwrap();
    let resp = h.router().oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let bytes = to_bytes(resp.into_body(), 256 * 1024).await.unwrap();
    let html = std::str::from_utf8(&bytes).unwrap();
    assert!(html.contains(r#"id="pending-data""#));
    assert!(html.contains("Pending approvals"));
}

/// Both inbox sinks, the `/inbox` data island and the `/pending.json`
/// poll, carry a memo's U+202E only as the visible escape.
#[tokio::test]
#[serial]
async fn inbox_sinks_carry_a_bidi_memo_escaped() {
    use stellar_agent_core::approval::fixtures::INBOX_REFERENCE;
    let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
    let _storage_home =
        stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
    let mut h = Harness::new("inbox-bidi");
    let ctx = Arc::try_unwrap(h.state.ctx).ok().unwrap();
    h.state.ctx = Arc::new(ctx.with_consent_recording(Arc::new(RecordingConsent::default())));
    let cookie = h.bootstrap().await;
    // The envelope carries the memo; the stored summary memo, which no
    // surface displays, is absent.
    let envelope = fixtures::payment_envelope(
        SOURCE_G,
        DEST_G,
        "XLM",
        2_500_000,
        Some("memo\u{202e}"),
        100,
        1_234_567,
    );
    h.insert(
        PendingApproval::new_payment_pending(
            envelope.clone(),
            envelope.as_bytes(),
            DEST_G.to_owned(),
            2_500_000,
            "XLM".to_owned(),
            None,
            100,
            1_234_567,
            uid(),
            DEFAULT_TTL_MS,
        )
        .unwrap(),
    );

    let get = |uri: &'static str| {
        Request::builder()
            .uri(uri)
            .header(header::HOST, HOST)
            .header(header::COOKIE, &cookie)
            .body(Body::empty())
            .unwrap()
    };
    let resp = h.router().oneshot(get("/inbox")).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let bytes = to_bytes(resp.into_body(), 256 * 1024).await.unwrap();
    let html = std::str::from_utf8(&bytes).unwrap();
    let island = json_island(html, "pending-data");
    assert!(!html.contains(INBOX_REFERENCE));
    assert!(html.contains(r#""value":"memo\\u{202e}""#), "{html}");
    assert!(!html.contains('\u{202e}'), "{html}");

    let resp = h.router().oneshot(get("/pending.json")).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let bytes = to_bytes(resp.into_body(), 64 * 1024).await.unwrap();
    let body = std::str::from_utf8(&bytes).unwrap();
    assert!(!body.contains('\u{202e}'), "{body}");
    let json: serde_json::Value = serde_json::from_str(body).unwrap();
    for data in [&island, &json] {
        assert_eq!(data["pending"][0]["agent_reference"], INBOX_REFERENCE);
    }
    assert_eq!(
        json["pending"][0]["summary"]["memo"]["value"],
        r"memo\u{202e}"
    );
}

#[tokio::test]
#[serial]
async fn inbox_get_without_cookie_is_404() {
    let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
    let _storage_home =
        stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
    let h = Harness::new("inbox-no-cookie");
    let req = Request::builder()
        .uri("/inbox")
        .header(header::HOST, HOST)
        .body(Body::empty())
        .unwrap();
    let resp = h.router().oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::NOT_FOUND);
}

/// The nonces of the inbox rows `entries`, in their order.
fn nonces_of(entries: &serde_json::Value) -> Vec<&str> {
    entries
        .as_array()
        .unwrap()
        .iter()
        .map(|entry| entry["approval_nonce"].as_str().unwrap())
        .collect()
}

/// Both inbox sinks list an approved, a rejected and a spent entry as settled,
/// and every undecided one as pending, also one that no page can approve. A
/// settled row carries a memo's U+202E only as the visible escape.
#[tokio::test]
#[serial]
async fn inbox_sinks_list_settled_entries_apart_from_waiting_ones() {
    let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
    let _storage_home =
        stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
    let mut h = Harness::new("inbox-settled");
    let payments = fixtures::insert_payment_per_state(&h.store_path, Some("memo\u{202e}"));
    let [waiting, settled @ ..] = payments.clone();
    let [inconsistent, passkey] = fixtures::insert_unapprovable(&h.store_path);
    let consent = Arc::new(RecordingConsent {
        inbox_path: Some(h.store_path.clone()),
        revoked_nonces: payments.into(),
        ..RecordingConsent::default()
    });
    let ctx = Arc::try_unwrap(h.state.ctx).ok().unwrap();
    h.state.ctx = Arc::new(ctx.with_consent_recording(consent.clone()));
    let cookie = h.bootstrap().await;
    for unavailable in [true, false] {
        consent
            .origin_unavailable
            .store(unavailable, std::sync::atomic::Ordering::SeqCst);

        let response = h.router().oneshot(cookie_get("/inbox", &cookie)).await;
        let island = json_island(&body_text(response.unwrap()).await, "pending-data");
        assert_eq!(island["unavailable"], false);
        let response = h
            .router()
            .oneshot(cookie_get("/pending.json", &cookie))
            .await;
        let body = body_text(response.unwrap()).await;
        assert!(!body.contains('\u{202e}'), "{body}");
        let poll: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(
            poll["settled"][0]["summary"]["memo"]["value"],
            r"memo\u{202e}"
        );
        for data in [&island, &poll] {
            if unavailable {
                assert_eq!(
                    nonces_of(&data["pending"]),
                    [&waiting, &inconsistent, &passkey]
                );
                assert_eq!(nonces_of(&data["settled"]), settled);
                assert!(data["settled"][0].get("revoked").is_none());
            } else {
                assert_eq!(nonces_of(&data["pending"]), [&inconsistent, &passkey]);
                let resolved = nonces_of(&data["settled"]);
                assert_eq!(resolved[0], waiting);
                assert_eq!(resolved[1..], settled);
                assert_eq!(data["settled"][0]["revoked"], true);
                assert_eq!(data["settled"][1]["revoked"], true);
                assert_eq!(data["settled"][1]["attested"], true);
                for tombstone in &data["settled"].as_array().unwrap()[2..] {
                    assert!(tombstone.get("revoked").is_none(), "{tombstone}");
                }
            }
        }
    }
}

/// `?include_expired=1` on `/inbox` and `/pending.json` lists an already
/// expired entry as settled, which the default (unset) query omits.
#[tokio::test]
#[serial]
async fn include_expired_query_flag_controls_expired_visibility() {
    let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
    let _storage_home =
        stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
    let h = Harness::new("include-expired");
    let cookie = h.bootstrap().await;
    let nonce = h.insert(payment_entry(1)); // TTL=1ms
    tokio::time::sleep(std::time::Duration::from_millis(10)).await;

    let default_req = Request::builder()
        .uri("/pending.json")
        .header(header::HOST, HOST)
        .header(header::COOKIE, &cookie)
        .body(Body::empty())
        .unwrap();
    let default_resp = h.router().oneshot(default_req).await.unwrap();
    let default_json = body_json(default_resp).await;
    assert_eq!(default_json["pending"], serde_json::json!([]));
    assert_eq!(default_json["settled"], serde_json::json!([]));
    assert_eq!(default_json["expired_count"], 1);

    let included_req = Request::builder()
        .uri("/pending.json?include_expired=1")
        .header(header::HOST, HOST)
        .header(header::COOKIE, &cookie)
        .body(Body::empty())
        .unwrap();
    let included_resp = h.router().oneshot(included_req).await.unwrap();
    let included_json = body_json(included_resp).await;
    assert_eq!(included_json["pending"], serde_json::json!([]));
    assert_eq!(nonces_of(&included_json["settled"]), [nonce.as_str()]);

    // The inbox page follows the last choice in its query, else its own default.
    let page = async |include_expired: bool, uri: &str| {
        let mut state = h.state.clone();
        state.include_expired = include_expired;
        let request = Request::builder()
            .uri(uri)
            .header(header::HOST, HOST)
            .header(header::COOKIE, &cookie)
            .body(Body::empty())
            .unwrap();
        let response = build_router(state, BOUND.parse().unwrap())
            .oneshot(request)
            .await
            .unwrap();
        let bytes = to_bytes(response.into_body(), 256 * 1024).await.unwrap();
        String::from_utf8(bytes.to_vec()).unwrap()
    };
    for (default, uri, shown) in [
        (false, "/inbox", false),
        (false, "/inbox?include_expired=1", true),
        (true, "/inbox", true),
        (true, "/inbox?other=1", true),
        (true, "/inbox?include_expired=2", true),
        (true, "/inbox?include_expired=0", false),
        (true, "/inbox?include_expired=1&include_expired=0", false),
        (false, "/inbox?include_expired=0&include_expired=1", true),
        // The poll of the page names its choice, so it needs no default.
        (true, "/pending.json", false),
        (false, "/pending.json", false),
        (
            false,
            "/pending.json?include_expired=1&include_expired=0",
            false,
        ),
        (
            false,
            "/pending.json?include_expired=0&include_expired=1&include_expired=2",
            true,
        ),
    ] {
        assert_eq!(
            page(default, uri).await.contains(&nonce),
            shown,
            "{default} {uri}"
        );
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// GET /approval/{nonce} — auth, not-found, and reshow
// ─────────────────────────────────────────────────────────────────────────────

#[tokio::test]
#[serial]
async fn detail_page_without_cookie_is_404() {
    let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
    let _storage_home =
        stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
    let h = Harness::new("detail-no-cookie");
    let nonce = h.insert(payment_entry(DEFAULT_TTL_MS));
    let req = Request::builder()
        .uri(format!("/approval/{nonce}"))
        .header(header::HOST, HOST)
        .body(Body::empty())
        .unwrap();
    let resp = h.router().oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::NOT_FOUND);
}

/// A session exists, but the submitted cookie value does not match it — a
/// forged or stale cookie, distinct from an absent one.
#[tokio::test]
#[serial]
async fn protected_route_with_wrong_cookie_value_is_404() {
    let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
    let _storage_home =
        stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
    let h = Harness::new("wrong-cookie-value");
    let cookie = h.bootstrap().await;
    let (name, _) = cookie.split_once('=').unwrap();
    let req = Request::builder()
        .uri("/pending.json")
        .header(header::HOST, HOST)
        .header(header::COOKIE, format!("{name}={}", "0".repeat(64)))
        .body(Body::empty())
        .unwrap();
    let resp = h.router().oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::NOT_FOUND);
}

#[tokio::test]
#[serial]
async fn detail_page_unknown_nonce_returns_not_found_page() {
    let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
    let _storage_home =
        stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
    let h = Harness::new("detail-unknown");
    let cookie = h.bootstrap().await;
    let req = Request::builder()
        .uri("/approval/credmarker7AAAAAAAAAAA")
        .header(header::HOST, HOST)
        .header(header::COOKIE, &cookie)
        .body(Body::empty())
        .unwrap();
    let resp = h.router().oneshot(req).await.unwrap();
    // A clean 200 "not found in queue" page, not a 404 — the caller is
    // already authenticated, so this is a normal UX case, not an
    // auth-boundary rejection.
    assert_eq!(resp.status(), StatusCode::OK);
    let bytes = to_bytes(resp.into_body(), 256 * 1024).await.unwrap();
    let html = std::str::from_utf8(&bytes).unwrap();
    assert!(html.contains("Approval not found"));
    assert!(html.contains("Approval ID must identify a pending approval"));
    assert!(html.contains(r#"href="/inbox""#));
    assert!(!html.contains("credmarker7"), "{html}");
}

/// The page hands the attestation over for a rule proposal alone: in the
/// answer to the approval, in the answers to a second approval and to a
/// rejection that comes too late, and after a reload. A payment, an MPP charge
/// and a trustline clawback opt-in show the next step instead.
#[tokio::test]
#[serial]
async fn only_a_rule_proposal_shows_its_attestation() {
    let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
    let _storage_home =
        stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
    let h = Harness::new("shown-attestation");
    let cookie = h.bootstrap().await;
    for (kind, entry) in [
        ("payment", payment_entry(DEFAULT_TTL_MS)),
        ("mpp", fixtures::mpp_pending_for("ui-router-test", &uid())),
        (
            "clawback",
            fixtures::clawback_opt_in_pending("stellar:testnet", DEST_G),
        ),
        ("rule", rule_entry("")),
    ] {
        let nonce = h.insert(entry);
        let digest = digest_body(&detail_island(&h, &cookie, &nonce).await["view_digest"]);
        let approved = body_json(post_approve(&h, &cookie, &nonce, digest.clone()).await).await;
        let recorded = PendingApprovalStore::open(h.store_path.clone())
            .unwrap()
            .get(&nonce)
            .unwrap()
            .attestation_blob_b64
            .clone();
        let again = body_json(post_approve(&h, &cookie, &nonce, digest).await).await;
        let rejected = body_json(post_reject(&h, &cookie, &nonce).await).await;
        assert_eq!(again["status"], "already_resolved", "{kind}: {again}");
        assert_eq!(rejected["status"], "already_resolved", "{kind}: {rejected}");
        let page = detail_html(&h, &cookie, &nonce).await;
        assert!(!page.contains(r#"id="approve-btn""#), "{kind}: {page}");
        if kind == "rule" {
            let recorded = recorded.unwrap();
            for answer in [&approved, &again, &rejected] {
                assert_eq!(answer["attestation"], recorded, "{answer}");
            }
            assert_eq!(approved["status"], "attested", "{approved}");
            assert!(page.contains(&recorded), "{page}");
        } else {
            assert_names_the_next_step(&approved);
            for answer in [&again, &rejected] {
                assert_eq!(
                    answer["message"],
                    stellar_agent_core::approval::APPROVED_MESSAGE,
                    "{kind}: {answer}"
                );
                assert!(answer.get("attestation").is_none(), "{kind}: {answer}");
            }
            assert!(
                page.contains(stellar_agent_core::approval::APPROVED_MESSAGE),
                "{kind}: {page}"
            );
            if let Some(recorded) = recorded {
                assert!(!page.contains(&recorded), "{kind}: {page}");
            }
        }
    }
}

/// The page and a repeated decision show neither the next step nor the
/// attestation of an approval that its own entry contradicts.
#[tokio::test]
#[serial]
async fn an_unusable_approval_shows_no_result() {
    let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
    let _storage_home =
        stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
    let h = Harness::new("unusable-approval");
    let cookie = h.bootstrap().await;
    for (case, edit) in fixtures::UNUSABLE_APPROVAL_EDITS {
        for entry in [payment_entry(DEFAULT_TTL_MS), rule_entry("")] {
            if case == "inconsistent" && entry.kind.kind_name() != "PaymentSimulated" {
                continue;
            }
            let nonce = h.insert(entry);
            let digest = digest_body(&detail_island(&h, &cookie, &nonce).await["view_digest"]);
            let approved = post_approve(&h, &cookie, &nonce, digest.clone()).await;
            assert_eq!(body_json(approved).await["status"], "attested", "{case}");
            fixtures::edit_inbox_row(&h.store_path, &nonce, edit);
            let page = detail_html(&h, &cookie, &nonce).await;
            assert!(!page.contains(r#"class="attested""#), "{case}: {page}");
            assert_eq!(
                page.contains(crate::INCONSISTENT_RECORDED_NOTICE),
                case == "inconsistent",
                "{case}: {page}"
            );
            assert!(!page.contains("Reject it."), "{case}: {page}");
            if case == "inconsistent" {
                let undecided = h.insert(payment_entry(DEFAULT_TTL_MS));
                fixtures::edit_inbox_row(&h.store_path, &undecided, edit);
                let page = detail_html(&h, &cookie, &undecided).await;
                assert!(page.contains(crate::INCONSISTENT_NOTICE), "{page}");
            }
            for response in [
                post_approve(&h, &cookie, &nonce, digest).await,
                post_reject(&h, &cookie, &nonce).await,
            ] {
                let answer = body_json(response).await;
                assert_ne!(
                    answer["message"],
                    stellar_agent_core::approval::APPROVED_MESSAGE,
                    "{case}"
                );
                assert!(answer.get("attestation").is_none(), "{case}: {answer}");
            }
        }
    }
}

/// The page of an approved request stops saying `Approved` once the stored
/// profile selects protection, because its ordinary consent does not count there.
#[tokio::test]
#[serial]
async fn a_switch_to_protection_withdraws_the_approved_page() {
    use stellar_agent_core::{approval::APPROVED_MESSAGE, profile};
    let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
    let _storage_home =
        stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
    let h = Harness::new("switched-protection");
    let cookie = h.bootstrap().await;
    let nonce = h.insert(payment_entry(DEFAULT_TTL_MS));
    let digest = digest_body(&detail_island(&h, &cookie, &nonce).await["view_digest"]);
    assert_names_the_next_step(&body_json(post_approve(&h, &cookie, &nonce, digest).await).await);
    let page = detail_html(&h, &cookie, &nonce).await;
    assert!(page.contains(APPROVED_MESSAGE), "{page}");

    let standard = profile::schema::Profile::builder_testnet("svc", "default", "nonce", "default");
    let mut stored = serde_json::to_value(standard.build()).unwrap();
    stored["protections"] = "mainnet-equivalent".into();
    stored["version"] = 3.into();
    profile::loader::save("ui-router-test", &serde_json::from_value(stored).unwrap()).unwrap();
    let page = detail_html(&h, &cookie, &nonce).await;
    assert!(!page.contains(APPROVED_MESSAGE), "{page}");
}

// ─────────────────────────────────────────────────────────────────────────────
// POST auth boundary (no session cookie at all)
// ─────────────────────────────────────────────────────────────────────────────

#[tokio::test]
#[serial]
async fn post_approve_and_reject_without_cookie_are_404() {
    let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
    let _storage_home =
        stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
    let h = Harness::new("post-no-cookie");
    let nonce = h.insert(payment_entry(DEFAULT_TTL_MS));

    for action in ["approve", "reject"] {
        let req = Request::builder()
            .method("POST")
            .uri(format!("/approval/{nonce}/{action}"))
            .header(header::HOST, HOST)
            .header(header::ORIGIN, ORIGIN)
            .body(Body::empty())
            .unwrap();
        let resp = h.router().oneshot(req).await.unwrap();
        assert_eq!(
            resp.status(),
            StatusCode::NOT_FOUND,
            "{action} without a session cookie must 404, not surface a CSRF error"
        );
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// GET /static/app.js
// ─────────────────────────────────────────────────────────────────────────────

#[tokio::test]
#[serial]
async fn static_app_js_requires_session_and_serves_expected_content() {
    let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
    let _storage_home =
        stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
    let h = Harness::new("app-js");

    let no_cookie_req = Request::builder()
        .uri("/static/app.js")
        .header(header::HOST, HOST)
        .body(Body::empty())
        .unwrap();
    let no_cookie_resp = h.router().oneshot(no_cookie_req).await.unwrap();
    assert_eq!(no_cookie_resp.status(), StatusCode::NOT_FOUND);

    let cookie = h.bootstrap().await;
    let req = Request::builder()
        .uri("/static/app.js")
        .header(header::HOST, HOST)
        .header(header::COOKIE, &cookie)
        .body(Body::empty())
        .unwrap();
    let resp = h.router().oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(
        resp.headers()
            .get(header::CONTENT_TYPE)
            .unwrap()
            .to_str()
            .unwrap(),
        "application/javascript; charset=utf-8"
    );
    let bytes = to_bytes(resp.into_body(), 256 * 1024).await.unwrap();
    assert_eq!(bytes.as_ref(), crate::web::APP_JS);
}

// ─────────────────────────────────────────────────────────────────────────────
// GET data endpoints under a locked store
// ─────────────────────────────────────────────────────────────────────────────

#[tokio::test]
#[serial]
async fn get_endpoints_report_busy_or_degrade_when_store_locked() {
    let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
    let _storage_home =
        stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
    let h = Harness::new("get-busy");
    let cookie = h.bootstrap().await;
    let nonce = h.insert(payment_entry(DEFAULT_TTL_MS));

    let holder = PendingApprovalStore::open(h.store_path.clone()).unwrap();

    // /pending.json: a data endpoint — busy surfaces as 503.
    let pending_req = Request::builder()
        .uri("/pending.json")
        .header(header::HOST, HOST)
        .header(header::COOKIE, &cookie)
        .body(Body::empty())
        .unwrap();
    let pending_resp = h.router().oneshot(pending_req).await.unwrap();
    assert_eq!(pending_resp.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(body_json(pending_resp).await["error"], "store_busy");

    // /approval/{nonce}: a page that needs the entry, so it says that the
    // wallet is busy and loads itself again.
    let detail_path = format!("/approval/{nonce}");
    let detail = || h.router().oneshot(cookie_get(&detail_path, &cookie));
    assert_busy_response(detail().await.unwrap(), TRUST_LINE_LOOPBACK, &nonce).await;

    // /inbox: a page, not a data endpoint. It still renders, says that the
    // list cannot be read, and does not claim that nothing waits.
    let inbox_req = Request::builder()
        .uri("/inbox")
        .header(header::HOST, HOST)
        .header(header::COOKIE, &cookie)
        .body(Body::empty())
        .unwrap();
    let inbox_resp = h.router().oneshot(inbox_req).await.unwrap();
    assert_eq!(inbox_resp.status(), StatusCode::OK);
    let html = body_text(inbox_resp).await;
    assert_eq!(json_island(&html, "pending-data")["unavailable"], true);
    assert!(html.contains(r#"id="empty-state" hidden>"#), "{html}");
    let notice = "The list cannot be read right now. This page tries again.";
    assert!(
        html.contains(&format!(
            r#"id="status" data-unavailable="{notice}">{notice}</p>"#
        )),
        "{html}"
    );
    drop(holder);

    let shown = detail().await.unwrap();
    assert_eq!(shown.status(), StatusCode::OK);
    assert!(!shown.headers().contains_key(header::REFRESH));
    assert!(body_text(shown).await.contains(&nonce));

    // An ended session stops the reloads, also beside a held store.
    let _holder = PendingApprovalStore::open(h.store_path.clone()).unwrap();
    h.clock.advance(SESSION_IDLE_TIMEOUT);
    let ended = detail().await.unwrap();
    assert_eq!(ended.status(), StatusCode::NOT_FOUND);
    assert!(!ended.headers().contains_key(header::REFRESH));
}

// ─────────────────────────────────────────────────────────────────────────────
// outcome_to_response: kinds outcome_to_response otherwise never reaches
// ─────────────────────────────────────────────────────────────────────────────

#[tokio::test]
#[serial]
async fn approve_toolset_first_invoke_gate_via_router_returns_grant_active() {
    let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
    let _storage_home =
        stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
    let h = Harness::new("toolset-router");
    let cookie = h.bootstrap().await;
    let entry = PendingApproval::new_toolset_first_invoke_gate_pending(
        "my-toolset".to_owned(),
        "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_owned(),
        "1.0.0".to_owned(),
        "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd".to_owned(),
        "sign-payment".to_owned(),
        "GAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAWHF".to_owned(),
        "XLM".to_owned(),
        0,
        1_000_000,
        uid(),
        DEFAULT_TTL_MS,
    )
    .unwrap();
    let nonce = h.insert(entry);
    let csrf = h.csrf_for(&nonce);

    let req = Request::builder()
        .method("POST")
        .uri(format!("/approval/{nonce}/approve"))
        .header(header::HOST, HOST)
        .header(header::ORIGIN, ORIGIN)
        .header(header::COOKIE, &cookie)
        .header("x-stellar-approval-csrf", csrf)
        .header("x-session-proof", h.proof())
        .body(h.view_digest_body(&nonce))
        .unwrap();
    let resp = h.router().oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(body_json(resp).await["status"], "grant_active");
}

#[tokio::test]
#[serial]
async fn approve_unknown_nonce_via_router_returns_not_found_status() {
    let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
    let _storage_home =
        stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
    let h = Harness::new("unknown-router");
    let cookie = h.bootstrap().await;
    let nonce = "AAAAAAAAAAAAAAAAAAAAAA".to_owned();
    let csrf = h.csrf_for(&nonce);

    let req = Request::builder()
        .method("POST")
        .uri(format!("/approval/{nonce}/approve"))
        .header(header::HOST, HOST)
        .header(header::ORIGIN, ORIGIN)
        .header(header::COOKIE, &cookie)
        .header("x-stellar-approval-csrf", csrf)
        .header("x-session-proof", h.proof())
        .body(h.view_digest_body(&nonce))
        .unwrap();
    let resp = h.router().oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(body_json(resp).await["status"], "not_found");
}

#[tokio::test]
#[serial]
async fn approve_sign_with_passkey_via_router_returns_wrong_kind_status() {
    let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
    let _storage_home =
        stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
    let h = Harness::new("passkey-router");
    let cookie = h.bootstrap().await;
    let entry = PendingApproval::new_passkey_pending(
        [0x01u8; 32],
        vec![0u8; 32],
        "CAAAA...BBBBB".to_owned(),
        vec![0],
        [0x02u8; 32],
        "localhost".to_owned(),
        uid(),
        DEFAULT_TTL_MS,
    )
    .unwrap();
    let nonce = h.insert(entry);
    let csrf = h.csrf_for(&nonce);

    let req = Request::builder()
        .method("POST")
        .uri(format!("/approval/{nonce}/approve"))
        .header(header::HOST, HOST)
        .header(header::ORIGIN, ORIGIN)
        .header(header::COOKIE, &cookie)
        .header("x-stellar-approval-csrf", csrf)
        .header("x-session-proof", h.proof())
        .body(h.view_digest_body(&nonce))
        .unwrap();
    let resp = h.router().oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::CONFLICT);
    let value = body_json(resp).await;
    assert_eq!(value["status"], "wrong_kind");
    assert_eq!(value["error"], "approval.wrong_kind");
}

/// A missing/unseeded attestation key surfaces `Outcome::Unavailable`
/// (503 `"unavailable"`), never a panic, distinct from `Outcome::Busy`.
#[tokio::test]
#[serial]
async fn approve_with_unseeded_keyring_returns_unavailable_status() {
    let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
    let _storage_home =
        stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
    stellar_agent_test_support::keyring_mock::install().unwrap();
    let dir = TempDir::new().unwrap();
    let store_path = dir.path().join("default.toml");
    let audit_path = dir.path().join("audit.log");
    let audit_writer = Arc::new(StdMutex::new(
        AuditWriter::open(audit_path, None).expect("audit writer"),
    ));
    // Deliberately never seed a password for this keyring entry.
    let ctx = DecisionContext::new(
        stellar_agent_core::approval::ApprovalContext::from_profile(
            "ui-router-unseeded",
            &stellar_agent_core::profile::schema::Profile::builder_testnet(
                "svc", "default", "nonce", "default",
            )
            .build(),
        ),
        store_path.clone(),
        KeyringEntryRef::new("stellar-agent-attestation-ui-router-unseeded", "default"),
        stellar_agent_core::profile::owner_key::OwnerKeyContext::for_profile_name("ui-test"),
        crate::decision::shared_writer(audit_writer),
        Some(dir.path().join("grants.toml")),
    )
    .with_consent_recording(Arc::new(RecordingConsent::default()));
    let bootstrap = OpaqueToken::generate();
    let bootstrap_hex = bootstrap.to_hex();
    let state = ServeState {
        presence: None,
        auth: Arc::new(StdMutex::new(AuthState::new(
            bootstrap,
            SessionPurpose::Inbox,
        ))),
        ctx: Arc::new(ctx),
        identity: Arc::new(PageIdentity::neutral()),
        include_expired: false,
    };
    let bound: SocketAddr = BOUND.parse().unwrap();
    let router = build_router(state.clone(), bound);

    let bootstrap_req = Request::builder()
        .uri(format!("/bootstrap/{bootstrap_hex}"))
        .header(header::HOST, HOST)
        .body(Body::empty())
        .unwrap();
    let bootstrap_resp = router.clone().oneshot(bootstrap_req).await.unwrap();
    let (cookie, proof) = read_bootstrap_response(bootstrap_resp).await;

    let entry = fixtures::payment_pending(
        SOURCE_G,
        DEST_G,
        "XLM",
        1_000,
        None,
        100,
        1,
        uid(),
        DEFAULT_TTL_MS,
    );
    let nonce = entry.approval_nonce.clone();
    {
        let mut store = PendingApprovalStore::open(store_path).unwrap();
        store
            .insert(entry, timefmt::now_unix_ms().unwrap())
            .unwrap();
    }
    let csrf = {
        let guard = state.auth.lock().unwrap();
        let session = guard.session.as_ref().unwrap();
        compute_csrf(&session.csrf_key, &nonce)
    };

    let approve_req = Request::builder()
        .method("POST")
        .uri(format!("/approval/{nonce}/approve"))
        .header(header::HOST, HOST)
        .header(header::ORIGIN, ORIGIN)
        .header(header::COOKIE, &cookie)
        .header("x-stellar-approval-csrf", csrf)
        .header("x-session-proof", &proof)
        .body(view_digest_body_for(&state.ctx, &nonce))
        .unwrap();
    let approve_resp = router.oneshot(approve_req).await.unwrap();
    assert_eq!(approve_resp.status(), StatusCode::SERVICE_UNAVAILABLE);
    let json = body_json(approve_resp).await;
    assert_eq!(json["status"], "unavailable");
    assert_eq!(json["retriable"], false);
}

// ─────────────────────────────────────────────────────────────────────────────
// Poisoned auth mutex: production must recover, never propagate the panic
// ─────────────────────────────────────────────────────────────────────────────

#[tokio::test]
#[serial]
async fn protected_route_survives_poisoned_auth_mutex() {
    let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
    let _storage_home =
        stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
    let h = Harness::new("poisoned-session");
    let cookie = h.bootstrap().await;

    // Poison the mutex on a background thread, mirroring a prior handler
    // panic while holding the lock.
    let auth = Arc::clone(&h.state.auth);
    let _ = std::thread::spawn(move || {
        let _guard = auth.lock().unwrap();
        panic!("intentional poison for coverage of the recovery path");
    })
    .join();
    assert!(h.state.auth.is_poisoned());

    // `require_session` recovers via `poison.into_inner()`: the session data
    // is still intact, so an authenticated request still succeeds.
    let req = Request::builder()
        .uri("/pending.json")
        .header(header::HOST, HOST)
        .header(header::COOKIE, &cookie)
        .body(Body::empty())
        .unwrap();
    let resp = h.router().oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
}

#[tokio::test]
#[serial]
async fn bootstrap_survives_poisoned_auth_mutex() {
    let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
    let _storage_home =
        stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
    let h = Harness::new("poisoned-bootstrap");

    let auth = Arc::clone(&h.state.auth);
    let _ = std::thread::spawn(move || {
        let _guard = auth.lock().unwrap();
        panic!("intentional poison for coverage of the recovery path");
    })
    .join();
    assert!(h.state.auth.is_poisoned());

    let req = Request::builder()
        .uri(format!("/bootstrap/{}", h.bootstrap_hex))
        .header(header::HOST, HOST)
        .body(Body::empty())
        .unwrap();
    let resp = h.router().oneshot(req).await.unwrap();
    let (cookie, _proof) = read_bootstrap_response(resp).await;
    assert!(cookie.starts_with("stellar_agent_approval_session_"));
}

// ─────────────────────────────────────────────────────────────────────────────
// A genuinely corrupt store file (not lock contention) reports "unavailable"
// ─────────────────────────────────────────────────────────────────────────────

#[tokio::test]
#[serial]
async fn get_endpoints_report_unavailable_on_corrupt_store_file() {
    let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
    let _storage_home =
        stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
    let h = Harness::new("corrupt-store-get");
    let cookie = h.bootstrap().await;
    std::fs::write(&h.store_path, b"this is not valid toml {{{").unwrap();

    let pending_req = Request::builder()
        .uri("/pending.json")
        .header(header::HOST, HOST)
        .header(header::COOKIE, &cookie)
        .body(Body::empty())
        .unwrap();
    let pending_resp = h.router().oneshot(pending_req).await.unwrap();
    assert_eq!(pending_resp.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(body_json(pending_resp).await["error"], "store_unavailable");

    let detail_req = Request::builder()
        .uri("/approval/AAAAAAAAAAAAAAAAAAAAAA")
        .header(header::HOST, HOST)
        .header(header::COOKIE, &cookie)
        .body(Body::empty())
        .unwrap();
    let detail_resp = h.router().oneshot(detail_req).await.unwrap();
    assert_eq!(detail_resp.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert!(!detail_resp.headers().contains_key(header::REFRESH));
    assert_eq!(body_json(detail_resp).await["error"], "store_unavailable");
}

#[tokio::test]
#[serial]
async fn authenticated_detail_renders_selected_context_and_envelope_source() {
    let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
    let _storage_home =
        stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
    let mut h = Harness::new("context-source");
    let context = &mut Arc::get_mut(&mut h.state.ctx).unwrap().context;
    context.profile_name = "treasury-route".to_owned();
    context.chain_id = "stellar:mainnet".to_owned();
    context.endpoint_host = "https://route-rpc.example".to_owned();
    context.signer_account = Some("GENROLLED".to_owned());
    // A payment whose operation source ([2; 32]) overrides its transaction
    // source ([1; 32]).
    let envelope = "AAAAAgAAAAABAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQAAAGQAAAAAAAAAAQAAAAAAAAAAAAAAAQAAAAEAAAAAAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgIAAAABAAAAAAMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAAAAAAAAAAAAD0JAAAAAAAAAAAA=";
    let entry = PendingApproval::new_payment_pending(
        envelope.to_owned(),
        envelope.as_bytes(),
        DEST_G.to_owned(),
        1_000_000,
        "XLM".to_owned(),
        None,
        100,
        1,
        uid(),
        DEFAULT_TTL_MS,
    )
    .unwrap();
    let nonce = h.insert(entry);
    let cookie = h.bootstrap().await;
    let response = h
        .router()
        .oneshot(
            Request::builder()
                .uri(format!("/approval/{nonce}"))
                .header(header::HOST, HOST)
                .header(header::COOKIE, cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let bytes = to_bytes(response.into_body(), 256 * 1024).await.unwrap();
    let html = std::str::from_utf8(&bytes).unwrap();
    for value in [
        "treasury-route",
        "stellar:mainnet",
        "https://route-rpc.example",
        "GENROLLED",
        "GABAEAQCAIBAEAQCAIBAEAQCAIBAEAQCAIBAEAQCAIBAEAQCAIBAEJXA",
    ] {
        assert!(html.contains(value), "missing {value}: {html}");
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// Session proof, lifetime and cookie shape
// ─────────────────────────────────────────────────────────────────────────────

/// A `POST` to `path` carrying the given cookie, CSRF value and proof headers.
fn mutation(path: &str, cookie: &str, csrf: Option<&str>, proof: Option<&str>) -> Request<Body> {
    let mut builder = Request::builder()
        .method("POST")
        .uri(path)
        .header(header::HOST, HOST)
        .header(header::ORIGIN, ORIGIN)
        .header(header::COOKIE, cookie);
    if let Some(csrf) = csrf {
        builder = builder.header("x-stellar-approval-csrf", csrf);
    }
    if let Some(proof) = proof {
        builder = builder.header("x-session-proof", proof);
    }
    builder.body(Body::empty()).unwrap()
}

/// A cookie-only `GET` of `path`.
fn cookie_get(path: &str, cookie: &str) -> Request<Body> {
    Request::builder()
        .uri(path)
        .header(header::HOST, HOST)
        .header(header::COOKIE, cookie)
        .body(Body::empty())
        .unwrap()
}

/// [`assert_busy_page`] for a response of a router.
pub(crate) async fn assert_busy_response(
    resp: axum::response::Response,
    trust_line: &str,
    nonce: &str,
) {
    let (status, headers) = (resp.status(), resp.headers().clone());
    assert_busy_page(status, &headers, &body_text(resp).await, trust_line, nonce);
}

async fn body_text(resp: axum::response::Response) -> String {
    let bytes = to_bytes(resp.into_body(), 256 * 1024).await.unwrap();
    String::from_utf8(bytes.to_vec()).unwrap()
}

/// The session cookie and a valid CSRF value do not authorize approve or
/// reject without the session proof: a missing, malformed, or wrong proof is
/// refused with `session_proof_invalid`, and neither the store nor the audit
/// log changes.
#[tokio::test]
#[serial]
async fn cookie_and_csrf_without_proof_cannot_mutate() {
    let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
    let _storage_home =
        stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
    let h = Harness::new("proof-required");
    let cookie = h.bootstrap().await;
    let nonce = h.insert(payment_entry(DEFAULT_TTL_MS));
    let csrf = h.csrf_for(&nonce);
    let store_before = std::fs::read(&h.store_path).unwrap();
    let audit_before = h.audit_bytes();
    let wrong = OpaqueToken::generate().to_hex();
    let session_id = h
        .state
        .auth
        .lock()
        .unwrap()
        .session
        .as_ref()
        .unwrap()
        .session_id
        .to_hex();

    for action in ["approve", "reject"] {
        for proof in [
            None,
            Some("not-a-proof"),
            Some(wrong.as_str()),
            Some(session_id.as_str()),
        ] {
            let resp = h
                .router()
                .oneshot(mutation(
                    &format!("/approval/{nonce}/{action}"),
                    &cookie,
                    Some(&csrf),
                    proof,
                ))
                .await
                .unwrap();
            assert_eq!(resp.status(), StatusCode::FORBIDDEN, "{action} {proof:?}");
            assert_eq!(
                body_json(resp).await,
                serde_json::json!({"error": "session_proof_invalid"}),
                "{action} {proof:?}"
            );
        }
    }

    assert_eq!(std::fs::read(&h.store_path).unwrap(), store_before);
    assert_eq!(h.audit_bytes(), audit_before);
    {
        let store = PendingApprovalStore::open(h.store_path.clone()).unwrap();
        let entry = store.get(&nonce).expect("entry still present");
        assert!(matches!(entry.kind, ApprovalKind::PaymentSimulated { .. }));
        assert!(entry.attestation_blob_b64.is_none());
    }

    // The same request with the proof, and the digest the page carries, is
    // the operator's and goes through.
    let mut approve = mutation(
        &format!("/approval/{nonce}/approve"),
        &cookie,
        Some(&csrf),
        Some(&h.proof()),
    );
    *approve.body_mut() = h.view_digest_body(&nonce);
    let resp = h.router().oneshot(approve).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(body_json(resp).await["status"], "attested");
}

/// The proof leaves the server once, in the successful bootstrap response.
/// No cookie-authorized page, script, JSON body, or header carries it, and a
/// repeated bootstrap cannot mint or recover it.
#[tokio::test]
#[serial]
async fn bootstrap_proof_is_one_shot_and_not_recoverable() {
    let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
    let _storage_home =
        stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
    let h = Harness::new("proof-one-shot");
    let nonce = h.insert(payment_entry(DEFAULT_TTL_MS));
    let cookie = h.bootstrap().await;
    let proof = h.proof();
    assert_eq!(proof.len(), 64);

    let paths = [
        "/inbox".to_owned(),
        "/inbox?include_expired=1".to_owned(),
        "/pending.json".to_owned(),
        format!("/approval/{nonce}"),
        "/approval/AAAAAAAAAAAAAAAAAAAAAA".to_owned(),
        "/static/app.js".to_owned(),
        "/static/app-shared.js".to_owned(),
        "/static/session-bootstrap.js".to_owned(),
    ];
    for path in &paths {
        let resp = h.router().oneshot(cookie_get(path, &cookie)).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK, "{path}");
        for value in resp.headers().values() {
            assert!(
                !value.to_str().unwrap_or_default().contains(&proof),
                "{path} header"
            );
        }
        assert!(!body_text(resp).await.contains(&proof), "{path} body");
    }

    let resp = h
        .router()
        .oneshot(cookie_get(
            &format!("/bootstrap/{}", h.bootstrap_hex),
            &cookie,
        ))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::NOT_FOUND);
    assert!(resp.headers().get(header::SET_COOKIE).is_none());
    assert!(!body_text(resp).await.contains(&proof));

    // The decision responses do not echo it either.
    let resp = h
        .router()
        .oneshot(mutation(
            &format!("/approval/{nonce}/reject"),
            &cookie,
            Some(&h.csrf_for(&nonce)),
            Some(&proof),
        ))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert!(!body_text(resp).await.contains(&proof));
}

/// The session cookie is bounded and per listener: `Max-Age` of the absolute
/// limit, `HttpOnly`, `SameSite=Strict`, `Path=/`, and a name no other
/// listener shares.
#[tokio::test]
#[serial]
async fn bootstrap_sets_max_age_and_distinct_cookie_names() {
    let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
    let _storage_home =
        stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
    let a = Harness::new("cookie-a");
    let b = Harness::new("cookie-b");
    let mut names = Vec::new();
    for h in [&a, &b] {
        let req = Request::builder()
            .uri(format!("/bootstrap/{}", h.bootstrap_hex))
            .header(header::HOST, HOST)
            .body(Body::empty())
            .unwrap();
        let resp = h.router().oneshot(req).await.unwrap();
        let set_cookie = resp
            .headers()
            .get(header::SET_COOKIE)
            .unwrap()
            .to_str()
            .unwrap()
            .to_owned();
        let attributes: Vec<&str> = set_cookie.split(';').map(str::trim).collect();
        assert!(attributes.contains(&"HttpOnly"), "{set_cookie}");
        assert!(attributes.contains(&"SameSite=Strict"), "{set_cookie}");
        assert!(attributes.contains(&"Path=/"), "{set_cookie}");
        assert!(
            attributes
                .contains(&format!("Max-Age={}", SESSION_ABSOLUTE_TIMEOUT.as_secs()).as_str()),
            "{set_cookie}"
        );
        assert_eq!(SESSION_ABSOLUTE_TIMEOUT.as_secs(), 28_800);
        let name = attributes[0].split_once('=').unwrap().0.to_owned();
        assert!(
            name.starts_with("stellar_agent_approval_session_"),
            "{name}"
        );
        assert!(
            name.len() > "stellar_agent_approval_session_".len(),
            "{name}"
        );
        names.push(name);
    }
    assert_ne!(
        names[0], names[1],
        "two listeners must not share a cookie name"
    );

    // The cookie of one listener does not open the other.
    let cookie_a = format!("{}={}", names[0], "0".repeat(64));
    let resp = b
        .router()
        .oneshot(cookie_get("/pending.json", &cookie_a))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::NOT_FOUND);
}

/// The secure form of a session cookie is the loopback cookie of the same
/// session followed by `; Secure`. The loopback
/// cookie keeps its exact bytes and carries no `Secure`.
#[test]
fn secure_session_cookie_adds_only_secure() {
    for purpose in [SessionPurpose::Inbox, SessionPurpose::Presence] {
        let token = OpaqueToken::generate();
        let hex = token.to_hex();
        let mut auth = AuthState::new(token, purpose);
        let now = auth.now();
        let session = auth.exchange_bootstrap(&hex, now).unwrap();
        let loopback = auth.set_cookie_value(&session);
        assert_eq!(
            loopback,
            format!(
                "{}={}; HttpOnly; SameSite=Strict; Path=/; Max-Age=28800",
                auth.cookie_name(),
                session.session_id.to_hex()
            )
        );
        assert!(!loopback.contains("Secure"), "{loopback}");
        let secure = auth.with_secure_cookie().set_cookie_value(&session);
        assert_eq!(secure, format!("{loopback}; Secure"));
    }
}

/// The router holds a session one tick before the idle limit and refuses it
/// exactly at the limit, on every route, for good.
#[tokio::test]
#[serial]
async fn idle_expiry_boundary() {
    let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
    let _storage_home =
        stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
    let h = Harness::new("idle-boundary");
    let nonce = h.insert(payment_entry(DEFAULT_TTL_MS));
    let cookie = h.bootstrap().await;
    let csrf = h.csrf_for(&nonce);
    let tick = std::time::Duration::from_secs(1);

    h.clock.advance(SESSION_IDLE_TIMEOUT - tick);
    let resp = h
        .router()
        .oneshot(cookie_get("/pending.json", &cookie))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);

    h.clock.advance(tick);
    let resp = h
        .router()
        .oneshot(cookie_get("/pending.json", &cookie))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::NOT_FOUND);
    let resp = h
        .router()
        .oneshot(mutation(
            &format!("/approval/{nonce}/approve"),
            &cookie,
            Some(&csrf),
            Some(&h.proof()),
        ))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::NOT_FOUND);
    assert!(h.state.auth.lock().unwrap().session.is_none());
    let store = PendingApprovalStore::open(h.store_path.clone()).unwrap();
    assert!(store.get(&nonce).unwrap().attestation_blob_b64.is_none());
}

/// Background polls, cookie-only page loads, and refused mutations never
/// record activity: the session still expires at the idle limit counted from
/// the bootstrap exchange.
#[tokio::test]
#[serial]
async fn polling_and_cookie_only_requests_do_not_extend_idle() {
    let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
    let _storage_home =
        stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
    let h = Harness::new("idle-polling");
    let nonce = h.insert(payment_entry(DEFAULT_TTL_MS));
    let cookie = h.bootstrap().await;
    let csrf = h.csrf_for(&nonce);
    let activity_csrf = h.csrf_for(crate::routes::SESSION_ACTIVITY_NONCE);
    let poll = std::time::Duration::from_secs(2);

    let mut elapsed = std::time::Duration::ZERO;
    while elapsed + poll < SESSION_IDLE_TIMEOUT {
        h.clock.advance(poll);
        elapsed += poll;
        let resp = h
            .router()
            .oneshot(cookie_get("/pending.json", &cookie))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK, "poll at {elapsed:?}");
    }
    for path in ["/inbox".to_owned(), format!("/approval/{nonce}")] {
        let resp = h
            .router()
            .oneshot(cookie_get(&path, &cookie))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK, "{path}");
    }
    let refused = [
        mutation(
            &format!("/approval/{nonce}/approve"),
            &cookie,
            Some(&csrf),
            None,
        ),
        mutation("/session/activity", &cookie, Some(&activity_csrf), None),
        mutation("/session/activity", &cookie, None, Some(&h.proof())),
        mutation("/session/activity", &cookie, Some(&csrf), Some(&h.proof())),
    ];
    for req in refused {
        let resp = h.router().oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::FORBIDDEN);
    }

    h.clock.advance(SESSION_IDLE_TIMEOUT - elapsed);
    let resp = h
        .router()
        .oneshot(cookie_get("/pending.json", &cookie))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::NOT_FOUND);
}

/// `POST /session/activity` with the proof and its CSRF value answers `204`
/// and moves the idle deadline; so does an authorized decision.
#[tokio::test]
#[serial]
async fn activity_and_decisions_extend_idle() {
    let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
    let _storage_home =
        stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
    let h = Harness::new("idle-activity");
    let first = h.insert(payment_entry(DEFAULT_TTL_MS));
    let cookie = h.bootstrap().await;
    let activity_csrf = h.csrf_for(crate::routes::SESSION_ACTIVITY_NONCE);
    let tick = std::time::Duration::from_secs(1);

    h.clock.advance(SESSION_IDLE_TIMEOUT - tick);
    let resp = h
        .router()
        .oneshot(mutation(
            "/session/activity",
            &cookie,
            Some(&activity_csrf),
            Some(&h.proof()),
        ))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::NO_CONTENT);
    assert!(body_text(resp).await.is_empty());

    h.clock.advance(SESSION_IDLE_TIMEOUT - tick);
    let resp = h
        .router()
        .oneshot(mutation(
            &format!("/approval/{first}/reject"),
            &cookie,
            Some(&h.csrf_for(&first)),
            Some(&h.proof()),
        ))
        .await
        .unwrap();
    assert_eq!(body_json(resp).await["status"], "rejected");

    h.clock.advance(SESSION_IDLE_TIMEOUT - tick);
    let resp = h
        .router()
        .oneshot(cookie_get("/pending.json", &cookie))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    h.clock.advance(tick);
    let resp = h
        .router()
        .oneshot(cookie_get("/pending.json", &cookie))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::NOT_FOUND);
}

/// Activity every ten minutes keeps the session only until the absolute
/// limit: one tick before it the session holds, at it the session is gone.
#[tokio::test]
#[serial]
async fn absolute_expiry_boundary() {
    let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
    let _storage_home =
        stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
    let h = Harness::new("absolute-boundary");
    let cookie = h.bootstrap().await;
    let activity_csrf = h.csrf_for(crate::routes::SESSION_ACTIVITY_NONCE);
    let step = std::time::Duration::from_secs(10 * 60);
    let tick = std::time::Duration::from_secs(1);
    let activity = |h: &Harness| {
        mutation(
            "/session/activity",
            &cookie,
            Some(&activity_csrf),
            Some(&h.proof()),
        )
    };

    let mut elapsed = std::time::Duration::ZERO;
    while elapsed + step < SESSION_ABSOLUTE_TIMEOUT {
        h.clock.advance(step);
        elapsed += step;
        let resp = h.router().oneshot(activity(&h)).await.unwrap();
        assert_eq!(
            resp.status(),
            StatusCode::NO_CONTENT,
            "activity at {elapsed:?}"
        );
    }
    h.clock.advance(SESSION_ABSOLUTE_TIMEOUT - elapsed - tick);
    let resp = h.router().oneshot(activity(&h)).await.unwrap();
    assert_eq!(resp.status(), StatusCode::NO_CONTENT);

    h.clock.advance(tick);
    let resp = h.router().oneshot(activity(&h)).await.unwrap();
    assert_eq!(resp.status(), StatusCode::NOT_FOUND);
    let resp = h
        .router()
        .oneshot(cookie_get("/pending.json", &cookie))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::NOT_FOUND);
}

/// The bootstrap page's script is reachable before any session exists and
/// serves the fixed bytes.
#[tokio::test]
#[serial]
async fn session_bootstrap_js_is_served_without_a_session() {
    let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
    let _storage_home =
        stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
    let h = Harness::new("bootstrap-js");
    let req = Request::builder()
        .uri("/static/session-bootstrap.js")
        .header(header::HOST, HOST)
        .body(Body::empty())
        .unwrap();
    let resp = h.router().oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(
        resp.headers().get(header::CONTENT_TYPE).unwrap(),
        "application/javascript; charset=utf-8"
    );
    let bytes = to_bytes(resp.into_body(), 64 * 1024).await.unwrap();
    assert_eq!(bytes.as_ref(), crate::web::SESSION_BOOTSTRAP_JS);
}

/// The bootstrap page keeps the listener's CSP and cache posture.
#[tokio::test]
#[serial]
async fn bootstrap_page_keeps_the_security_headers() {
    let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
    let _storage_home =
        stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
    let h = Harness::new("bootstrap-headers");
    let req = Request::builder()
        .uri(format!("/bootstrap/{}", h.bootstrap_hex))
        .header(header::HOST, HOST)
        .body(Body::empty())
        .unwrap();
    let resp = h.router().oneshot(req).await.unwrap();
    let headers = resp.headers();
    let csp = headers
        .get(header::CONTENT_SECURITY_POLICY)
        .unwrap()
        .to_str()
        .unwrap();
    let script_src: Vec<&str> = csp
        .split(';')
        .map(str::trim)
        .filter(|directive| directive.starts_with("script-src"))
        .collect();
    assert_eq!(script_src, ["script-src 'self'"], "{csp}");
    assert_eq!(headers.get(header::CACHE_CONTROL).unwrap(), "no-store");
    assert_eq!(headers.get(header::REFERRER_POLICY).unwrap(), "no-referrer");
}

/// Each request span records the matched route template: neither the
/// bootstrap token, nor an approval nonce, nor the session proof an
/// authorized mutation carries reaches the trace, and a request that matches
/// no route records the fixed label.
#[tokio::test(flavor = "current_thread")]
#[serial]
async fn bootstrap_trace_redacts_token() {
    let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
    let _storage_home =
        stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
    let h = Harness::new("bootstrap-trace");
    let nonce = h.insert(payment_entry(DEFAULT_TTL_MS));
    let capture = crate::trace_capture::SpanCapture::install();

    let cookie = h.bootstrap().await;
    let proof = h.proof();
    let replay = Request::builder()
        .uri(format!("/bootstrap/{}", h.bootstrap_hex))
        .header(header::HOST, HOST)
        .body(Body::empty())
        .unwrap();
    let resp = h.router().oneshot(replay).await.unwrap();
    assert_eq!(resp.status(), StatusCode::NOT_FOUND);
    let resp = h
        .router()
        .oneshot(cookie_get("/pending.json", &cookie))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let resp = h
        .router()
        .oneshot(cookie_get(&format!("/approval/{nonce}"), &cookie))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let resp = h
        .router()
        .oneshot(cookie_get(&format!("/unknown/{nonce}"), &cookie))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::NOT_FOUND);
    let resp = h
        .router()
        .oneshot(mutation(
            "/session/activity",
            &cookie,
            Some(&h.csrf_for(crate::routes::SESSION_ACTIVITY_NONCE)),
            Some(&proof),
        ))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::NO_CONTENT);

    assert_eq!(
        capture.span_paths("approval_inbox_request"),
        [
            "/bootstrap/{token}",
            "/bootstrap/{token}",
            "/pending.json",
            "/approval/{nonce}",
            stellar_agent_loopback_http::request_trace::UNMATCHED_ROUTE_LABEL,
            "/session/activity",
        ],
        "{:?}",
        capture.lines()
    );
    for line in capture.lines() {
        assert!(!line.contains(&h.bootstrap_hex), "token in trace: {line}");
        assert!(!line.contains(&nonce), "nonce in trace: {line}");
        assert!(!line.contains(&proof), "proof in trace: {line}");
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// What the page showed
// ─────────────────────────────────────────────────────────────────────────────

/// The `#approval-data` island of the detail page of `nonce`.
async fn detail_island(h: &Harness, cookie: &str, nonce: &str) -> serde_json::Value {
    json_island(&detail_html(h, cookie, nonce).await, "approval-data")
}

/// The detail page of `nonce`.
async fn detail_html(h: &Harness, cookie: &str, nonce: &str) -> String {
    let (status, page) = detail_answer(h, cookie, nonce).await;
    assert_eq!(status, StatusCode::OK);
    page
}

/// The status and the body of the detail page of `nonce`.
async fn detail_answer(h: &Harness, cookie: &str, nonce: &str) -> (StatusCode, String) {
    let req = Request::builder()
        .uri(format!("/approval/{nonce}"))
        .header(header::HOST, HOST)
        .header(header::COOKIE, cookie)
        .body(Body::empty())
        .unwrap();
    let resp = h.router().oneshot(req).await.unwrap();
    let status = resp.status();
    let bytes = to_bytes(resp.into_body(), 256 * 1024).await.unwrap();
    (status, String::from_utf8(bytes.to_vec()).unwrap())
}

/// Posts an approve of `nonce` with `body`.
async fn post_approve(
    h: &Harness,
    cookie: &str,
    nonce: &str,
    body: impl Into<Body>,
) -> axum::response::Response {
    let req = Request::builder()
        .method("POST")
        .uri(format!("/approval/{nonce}/approve"))
        .header(header::HOST, HOST)
        .header(header::ORIGIN, ORIGIN)
        .header(header::COOKIE, cookie)
        .header("x-stellar-approval-csrf", h.csrf_for(nonce))
        .header("x-session-proof", h.proof())
        .header(header::CONTENT_TYPE, "application/json")
        .body(body.into())
        .unwrap();
    h.router().oneshot(req).await.unwrap()
}

/// Posts a reject of `nonce`.
async fn post_reject(h: &Harness, cookie: &str, nonce: &str) -> axum::response::Response {
    let req = Request::builder()
        .method("POST")
        .uri(format!("/approval/{nonce}/reject"))
        .header(header::HOST, HOST)
        .header(header::ORIGIN, ORIGIN)
        .header(header::COOKIE, cookie)
        .header("x-stellar-approval-csrf", h.csrf_for(nonce))
        .header("x-session-proof", h.proof())
        .body(Body::empty())
        .unwrap();
    h.router().oneshot(req).await.unwrap()
}

fn digest_body(digest: &serde_json::Value) -> String {
    serde_json::json!({ "view_digest": digest }).to_string()
}

#[tokio::test]
#[serial]
async fn an_approve_of_a_replaced_entry_answers_changed_consent() {
    let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
    let _storage_home =
        stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
    let h = Harness::new("replaced-entry");
    let cookie = h.bootstrap().await;
    let entry = payment_entry(DEFAULT_TTL_MS);
    let nonce = h.insert(entry.clone());
    let shown = detail_island(&h, &cookie, &nonce).await["view_digest"].clone();
    let path = h.store_path.clone();
    let fired = std::rc::Rc::new(std::cell::Cell::new(false));
    let hook_fired = fired.clone();
    crate::decision::wait_hook::install(crate::decision::wait_hook::Wait::Key, move || {
        hook_fired.set(true);
        let text = std::fs::read_to_string(&path).unwrap();
        let before = format!("expires_at_unix_ms = {}", entry.expires_at_unix_ms);
        let after = format!("expires_at_unix_ms = {}", entry.expires_at_unix_ms + 1);
        assert_eq!(text.matches(&before).count(), 1);
        std::fs::write(path, text.replace(&before, &after)).unwrap();
    });
    for _ in 0..2 {
        assert_presence_changed(post_approve(&h, &cookie, &nonce, digest_body(&shown)).await).await;
        assert_unattested(&h, &nonce);
    }
    assert!(fired.get());
}

async fn assert_presence_changed(resp: axum::response::Response) {
    assert_eq!(resp.status(), StatusCode::CONFLICT);
    let json = body_json(resp).await;
    assert_eq!(json["error"], "approval.presence_changed");
    assert_eq!(
        json["message"],
        "The consent details have changed; reload the approval page and review them again."
    );
}

fn assert_unattested(h: &Harness, nonce: &str) {
    let store = PendingApprovalStore::open(h.store_path.clone()).unwrap();
    assert!(store.get(nonce).unwrap().attestation_blob_b64.is_none());
    drop(store);
    let log = h.audit_bytes().unwrap_or_default();
    assert!(
        !String::from_utf8_lossy(&log).contains(r#""kind":"approval_attested""#),
        "no consent row"
    );
}

fn rule_entry(name_suffix: &str) -> PendingApproval {
    let mut definition = fixtures::rule_proposal_snapshot();
    definition.name.push_str(name_suffix);
    PendingApproval::new_rule_proposal_pending(
        "CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA".to_owned(),
        stellar_agent_core::profile::caip2::TESTNET_PASSPHRASE.to_owned(),
        "stellar:testnet".to_owned(),
        definition,
        "fixture summary".to_owned(),
        uid(),
        DEFAULT_TTL_MS,
    )
    .unwrap()
}

/// The detail page carries the view digest of the entry it renders, and
/// none for an entry no surface can approve.
#[tokio::test]
#[serial]
async fn the_detail_page_carries_the_digest_of_the_entry_it_renders() {
    let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
    let _storage_home =
        stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
    let h = Harness::new("page-digest");
    let cookie = h.bootstrap().await;
    let entry = payment_entry(DEFAULT_TTL_MS);
    let expected = approval_view_digest(&entry, &h.state.ctx.context.binding()).unwrap();
    let nonce = h.insert(entry);
    let island = detail_island(&h, &cookie, &nonce).await;
    assert_eq!(island["approvable"], true);
    assert_eq!(
        island["view_digest"],
        stellar_agent_core::hex::encode(&expected)
    );

    let mut inconsistent = payment_entry(DEFAULT_TTL_MS);
    let ApprovalKind::PaymentSimulated {
        envelope_xdr_b64, ..
    } = &mut inconsistent.kind
    else {
        unreachable!()
    };
    *envelope_xdr_b64 = fixtures::payment_envelope(SOURCE_G, SOURCE_G, "XLM", 9, None, 100, 1);
    let nonce = h.insert(inconsistent);
    let island = detail_island(&h, &cookie, &nonce).await;
    assert_eq!(island["view_digest"], serde_json::Value::Null);

    let nonce = h.insert(payment_entry(1));
    std::thread::sleep(std::time::Duration::from_millis(5));
    let island = detail_island(&h, &cookie, &nonce).await;
    assert_eq!(island["approvable"], false);
    assert_eq!(island["view_digest"], serde_json::Value::Null);
}

/// The page renders one request, a same-user writer swaps in another valid
/// one, and the approve the page sends refuses and attests nothing. A
/// reload renders the current request, and its approve attests that one.
#[tokio::test]
#[serial]
async fn an_entry_swapped_after_the_page_loaded_is_not_attested() {
    let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
    let _storage_home =
        stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
    let payment_d1 = fixtures::payment_pending(
        SOURCE_G,
        DEST_G,
        "XLM",
        90_000_000,
        None,
        100,
        1_234_567,
        uid(),
        DEFAULT_TTL_MS,
    );
    for (kind, d2, mut d1) in [
        ("payment", payment_entry(DEFAULT_TTL_MS), payment_d1),
        ("rule", rule_entry(""), rule_entry("-other")),
    ] {
        let h = Harness::new(&format!("page-swap-{kind}"));
        let cookie = h.bootstrap().await;
        let nonce = h.insert(d2);
        let shown = detail_island(&h, &cookie, &nonce).await["view_digest"].clone();
        assert!(shown.is_string(), "{kind}");

        d1.approval_nonce.clone_from(&nonce);
        {
            let mut store = PendingApprovalStore::open(h.store_path.clone()).unwrap();
            assert!(store.remove(&nonce).unwrap());
            store
                .insert(d1.clone(), timefmt::now_unix_ms().unwrap())
                .unwrap();
        }
        let resp = post_approve(&h, &cookie, &nonce, digest_body(&shown)).await;
        assert_presence_changed(resp).await;
        assert_unattested(&h, &nonce);

        let reloaded = detail_island(&h, &cookie, &nonce).await["view_digest"].clone();
        assert_ne!(
            reloaded, shown,
            "{kind}: the reload renders the current entry"
        );
        let resp = post_approve(&h, &cookie, &nonce, digest_body(&reloaded)).await;
        assert_eq!(resp.status(), StatusCode::OK, "{kind}");
        let json = body_json(resp).await;
        assert_eq!(json["status"], "attested", "{kind}");
        let blob = PendingApprovalStore::open(h.store_path.clone())
            .unwrap()
            .get(&nonce)
            .unwrap()
            .decoded_attestation_blob()
            .unwrap();
        let binding = h.state.ctx.context.binding();
        let expected = compute_attestation_v4(
            &h.raw_key,
            &binding,
            &nonce,
            &stellar_agent_core::approval::approval_view_subject(&d1, &binding).unwrap(),
            &d1.process_uid,
            &d1.attested_lifetime(),
            &AttestedApprover::Local,
        );
        assert_eq!(
            blob, expected,
            "{kind}: the attestation binds the reloaded entry"
        );
    }
}

/// The inbox shows both buttons for an x402 payment and decides it like every
/// other payment. The attestation passes the check `stellar_x402_create_payment`
/// makes over the entry's intent.
#[tokio::test]
#[serial]
async fn the_inbox_approves_and_rejects_an_x402_payment() {
    use stellar_agent_core::profile::caip2::Caip2;
    let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
    let _storage_home =
        stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
    let h = Harness::new("x402");
    let cookie = h.bootstrap().await;
    let entry = |byte| {
        fixtures::x402_pending_on_chain(
            Caip2::Testnet,
            fixtures::sc_contract(4),
            fixtures::sc_contract(byte),
            DEFAULT_TTL_MS,
        )
    };

    let nonce = h.insert(entry(5));
    let page = detail_html(&h, &cookie, &nonce).await;
    assert!(page.contains(r#"id="approve-btn""#), "{page}");
    assert!(page.contains("Approve payment"), "{page}");
    assert!(page.contains(r#"id="reject-btn""#), "{page}");
    let resp = post_approve(&h, &cookie, &nonce, h.view_digest_body(&nonce)).await;
    assert_eq!(resp.status(), StatusCode::OK);
    let json = body_json(resp).await;
    assert_names_the_next_step(&json);
    let store = PendingApprovalStore::open(h.store_path.clone()).unwrap();
    let stored = store.get(&nonce).unwrap().clone();
    drop(store);
    let blob = stored.decoded_attestation_blob().unwrap();
    let ApprovalKind::X402Payment {
        intent_digest,
        home_domain,
        ..
    } = &stored.kind
    else {
        panic!("x402 entry: {}", stored.kind.kind_name());
    };
    assert!(verify_attestation(
        &h.raw_key,
        &h.state.ctx.context.binding(),
        &nonce,
        &stellar_agent_core::approval::subject::x402_kind_subject(
            intent_digest,
            home_domain.as_deref()
        ),
        &stored.process_uid,
        &stored.attestation_scope().unwrap(),
        &blob
    ));

    let nonce = h.insert(entry(6));
    let req = Request::builder()
        .method("POST")
        .uri(format!("/approval/{nonce}/reject"))
        .header(header::HOST, HOST)
        .header(header::ORIGIN, ORIGIN)
        .header(header::COOKIE, &cookie)
        .header("x-stellar-approval-csrf", h.csrf_for(&nonce))
        .header("x-session-proof", h.proof())
        .body(Body::empty())
        .unwrap();
    let resp = h.router().oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(body_json(resp).await["status"], "rejected");
}

/// An x402 entry without readable terms shows no Approve button, and an approve
/// refuses it and writes nothing. An invocation that is no transfer is
/// inconsistent. One that does not decode stops the store from loading.
#[tokio::test]
#[serial]
async fn the_inbox_refuses_an_x402_payment_without_terms() {
    let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
    let _storage_home =
        stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
    let chain = stellar_agent_core::profile::caip2::Caip2::Testnet;
    for (label, entry, page_status, refusal_status, refusal) in [
        (
            "x402-no-transfer",
            fixtures::x402_without_terms(chain, DEFAULT_TTL_MS),
            StatusCode::OK,
            StatusCode::CONFLICT,
            serde_json::json!({
                "status": "inconsistent",
                "error": "approval.entry_inconsistent",
                "message": "This request cannot be approved: what it shows does not match what it would authorize. Reject it.",
            }),
        ),
        (
            "x402-undecodable",
            fixtures::x402_undecodable(chain, DEFAULT_TTL_MS),
            StatusCode::SERVICE_UNAVAILABLE,
            StatusCode::SERVICE_UNAVAILABLE,
            serde_json::json!({ "status": "unavailable", "retriable": false }),
        ),
    ] {
        let h = Harness::new(label);
        let cookie = h.bootstrap().await;
        let nonce = h.insert(entry);
        let written = || (std::fs::read(&h.store_path).unwrap(), h.audit_bytes());
        let before = written();
        let (status, page) = detail_answer(&h, &cookie, &nonce).await;
        assert_eq!(status, page_status, "{label}: {page}");
        assert!(!page.contains(r#"id="approve-btn""#), "{label}: {page}");
        assert_eq!(
            page.contains(r#"id="reject-btn""#),
            page_status == StatusCode::OK,
            "{label}: {page}"
        );
        // The page of such an entry carries no view digest.
        let body = digest_body(&serde_json::Value::Null);
        let resp = post_approve(&h, &cookie, &nonce, body).await;
        assert_eq!(resp.status(), refusal_status, "{label}");
        assert_eq!(body_json(resp).await, refusal, "{label}");
        assert_eq!(written(), before, "{label}: nothing is written");
    }
}

/// An approve without a well-formed digest of the current entry refuses.
#[tokio::test]
#[serial]
async fn a_missing_or_malformed_view_digest_refuses() {
    let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
    let _storage_home =
        stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
    let h = Harness::new("malformed-digest");
    let cookie = h.bootstrap().await;
    let nonce = h.insert(payment_entry(DEFAULT_TTL_MS));
    let shown = detail_island(&h, &cookie, &nonce).await["view_digest"]
        .as_str()
        .unwrap()
        .to_owned();
    for body in [
        String::new(),
        "{}".to_owned(),
        r#"{"view_digest":null}"#.to_owned(),
        format!(r#"{{"view_digest":"{}"}}"#, "zz".repeat(32)),
        format!(r#"{{"view_digest":"{}"}}"#, &shown[..63]),
        format!(r#"{{"view_digest":"{shown}","nonce":"{nonce}"}}"#),
    ] {
        let resp = post_approve(&h, &cookie, &nonce, body.clone()).await;
        assert_presence_changed(resp).await;
        assert_unattested(&h, &nonce);
    }
    let resp = post_approve(&h, &cookie, &nonce, digest_body(&shown.into())).await;
    assert_eq!(body_json(resp).await["status"], "attested");
}
