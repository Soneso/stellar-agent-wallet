//! Routes and handlers of the approval inbox.
//!
//! | Method | Path | Handler | Auth |
//! |--------|------|---------|------|
//! | `GET`  | `/bootstrap/{token}` | [`bootstrap_get`] | one-time token |
//! | `GET`  | `/inbox` | [`inbox_get`] | session cookie |
//! | `GET`  | `/pending.json` | [`pending_json`] | session cookie |
//! | `GET`  | `/approval/{nonce}` | [`approval_detail_get`] | session cookie |
//! | `POST` | `/approval/{nonce}/approve` | [`approve_post`] | session + CSRF + proof |
//! | `POST` | `/approval/{nonce}/reject` | [`reject_post`] | session + CSRF + proof |
//! | `POST` | `/approval/{nonce}/revoke` | [`revoke_post`] | session + CSRF + proof |
//! | `POST` | `/session/activity` | [`session_activity_post`] | session + CSRF + proof |
//! | `GET`  | `/static/app-shared.js` | [`app_shared_js`] | session cookie |
//! | `GET`  | `/static/app.js` | [`app_js`] | session cookie |
//! | `GET`  | `/static/revoke.js` | [`revoke_js`] | session cookie |
//! | `GET`  | `/static/revoke.css` | [`revoke_css`] | session cookie |
//! | `GET`  | `/static/session-bootstrap.js` | [`session_bootstrap_js`] | none |
//!
//! A protected inbox also serves the consent routes of [`crate::presence`].
//!
//! Each handler authorizes its request before it calls [`apply_decision`], which
//! checks no session, CSRF value or proof. [`crate::auth`] describes the session.

use axum::{
    Router,
    body::Bytes,
    extract::{Path, RawQuery, State},
    http::{HeaderMap, HeaderValue, StatusCode, header},
    response::{Html, IntoResponse, Response},
    routing::{get, post},
};
use serde_json::json;

use stellar_agent_core::approval::error::ApprovalError;
use stellar_agent_core::approval::{
    APPROVED_MESSAGE, DEFAULT_RETRY_ATTEMPTS, DEFAULT_RETRY_BACKOFF, PendingApprovalView,
    approval_view_digest, open_with_retry,
};
use stellar_agent_core::timefmt;
use stellar_agent_loopback_http::brand::{PageIdentity, TRUST_LINE_LOOPBACK};

use crate::ServeState;
use crate::auth::{CSRF_HEADER_NAME, SessionState, require_session_proof, verify_csrf};
use crate::decision::{
    Decision, Outcome, RequestIdentity, RevocationControl, apply_decision, shown_view_digest,
};
use crate::presence::session_asset;
use crate::templates::{
    BLOCKED_MESSAGE, ConsentState, DetailSurface, pending_json_value, render_blocked_page,
    render_busy_page, render_detail_page_with, render_inbox_page, render_not_found_page,
    with_revocation_control,
};
use crate::web;

/// The nonce that the CSRF value of `POST /session/activity` is bound to.
pub(crate) const SESSION_ACTIVITY_NONCE: &str = "session-activity";

/// The inbox routes, without the layers that [`crate::start_serve`] adds.
pub(crate) fn build_router() -> Router<ServeState> {
    Router::new()
        .route("/bootstrap/{token}", get(bootstrap_get))
        .route("/inbox", get(inbox_get))
        .route("/pending.json", get(pending_json))
        .route("/approval/{nonce}", get(approval_detail_get))
        .route("/approval/{nonce}/approve", post(approve_post))
        .route("/approval/{nonce}/reject", post(reject_post))
        .route("/approval/{nonce}/revoke", post(revoke_post))
        .route("/session/activity", post(session_activity_post))
        .route("/static/app-shared.js", get(app_shared_js))
        .route("/static/app.js", get(app_js))
        .route("/static/revoke.js", get(revoke_js))
        .route("/static/revoke.css", get(revoke_css))
        .route("/static/session-bootstrap.js", get(session_bootstrap_js))
}

/// The query pair that lists expired entries; `web/app.js` sends it.
const INCLUDE_EXPIRED: &str = "include_expired=1";
/// The query pair that leaves expired entries out; `web/app.js` sends it.
const EXCLUDE_EXPIRED: &str = "include_expired=0";

/// Whether the inbox page or its poll lists expired entries: the last of the
/// two pairs in the raw query decides, else `default`.
fn inbox_includes_expired(raw_query: Option<&str>, default: bool) -> bool {
    raw_query
        .into_iter()
        .flat_map(|q| q.rsplit('&'))
        .find_map(|pair| match pair {
            INCLUDE_EXPIRED => Some(true),
            EXCLUDE_EXPIRED => Some(false),
            _ => None,
        })
        .unwrap_or(default)
}

/// A `404` without a body, for an absent, malformed, mismatched or expired
/// session.
///
/// One answer for all four does not tell a prober that a session exists.
fn not_found() -> Response {
    StatusCode::NOT_FOUND.into_response()
}

fn csrf_rejected() -> Response {
    (
        StatusCode::FORBIDDEN,
        [(header::CONTENT_TYPE, "application/json")],
        json!({"error": "csrf_rejected"}).to_string(),
    )
        .into_response()
}

/// What the `store_busy` answer tells the owner.
///
/// It names no store, because a busy approval store, credential store and
/// policy-state lock share it.
pub const STORE_BUSY_MESSAGE: &str = "The wallet is busy with another request; try again.";

/// The retriable `503` `store_busy` answer of both approval listeners.
#[must_use]
pub fn store_busy() -> Response {
    (
        StatusCode::SERVICE_UNAVAILABLE,
        [(header::CONTENT_TYPE, "application/json")],
        json!({"error": "store_busy", "message": STORE_BUSY_MESSAGE, "retriable": true})
            .to_string(),
    )
        .into_response()
}

/// Seconds until the browser loads [`busy_page`] again: the poll interval of the
/// lists, `POLL_INTERVAL_MS` in `web/app_shared.js`.
const BUSY_RELOAD_SECONDS: u16 = 2;

/// The `503` page of both approval listeners for a page load that meets a busy
/// lock. Every other request gets [`store_busy`].
///
/// The `Refresh` header names no address, so the browser loads the same one
/// again. `trust_line` is as for [`render_not_found_page`].
#[must_use]
pub fn busy_page(identity: &PageIdentity, trust_line: &str) -> Response {
    (
        StatusCode::SERVICE_UNAVAILABLE,
        [(header::REFRESH, HeaderValue::from(BUSY_RELOAD_SECONDS))],
        Html(render_busy_page(identity, trust_line)),
    )
        .into_response()
}

fn store_unavailable() -> Response {
    (
        StatusCode::SERVICE_UNAVAILABLE,
        [(header::CONTENT_TYPE, "application/json")],
        json!({"error": "store_unavailable", "retriable": false}).to_string(),
    )
        .into_response()
}

/// The live session whose cookie the request carries, or a `404` response.
///
/// It records no activity.
#[allow(
    clippy::result_large_err,
    reason = "the Err variant is the ready-to-return axum Response for the auth-boundary rejection; boxing would only add an allocation on the reject path"
)]
pub(crate) fn require_session(
    auth: &std::sync::Mutex<crate::auth::AuthState>,
    headers: &HeaderMap,
) -> Result<SessionState, Response> {
    let mut guard = match auth.lock() {
        Ok(g) => g,
        Err(poison) => poison.into_inner(),
    };
    let now = guard.now();
    guard.require_session(headers, now).ok_or_else(not_found)
}

/// Authorizes a state-changing request and records its activity.
///
/// It checks the session cookie, then the CSRF value of `csrf_nonce`, then the
/// session proof. The refusals are `404`, `403` `csrf_rejected` and `403`
/// `session_proof_invalid`. A session that passes these checks but expires
/// before its activity is recorded answers `404`.
#[allow(
    clippy::result_large_err,
    reason = "the Err variant is the ready-to-return axum Response for the auth-boundary rejection; boxing would only add an allocation on the reject path"
)]
pub(crate) fn authorize_mutation(
    auth: &std::sync::Mutex<crate::auth::AuthState>,
    headers: &HeaderMap,
    csrf_nonce: &str,
) -> Result<(), Response> {
    let session = require_session(auth, headers)?;
    require_csrf(&session, headers, csrf_nonce)?;
    require_session_proof(&session, headers)?;
    let mut guard = match auth.lock() {
        Ok(g) => g,
        Err(poison) => poison.into_inner(),
    };
    let now = guard.now();
    if guard.record_activity(&session.session_id, now) {
        Ok(())
    } else {
        Err(not_found())
    }
}

#[allow(
    clippy::result_large_err,
    reason = "the Err variant is the ready-to-return axum Response for the CSRF rejection; boxing would only add an allocation on the reject path"
)]
fn require_csrf(session: &SessionState, headers: &HeaderMap, nonce: &str) -> Result<(), Response> {
    let submitted = headers
        .get(CSRF_HEADER_NAME)
        .and_then(|v| v.to_str().ok())
        .ok_or_else(csrf_rejected)?;
    if verify_csrf(&session.csrf_key, nonce, submitted) {
        Ok(())
    } else {
        Err(csrf_rejected())
    }
}

enum SnapshotResult {
    Ok {
        /// The entries that await a decision.
        pending: Vec<PendingApprovalView>,
        /// Every other entry; an expired one only with `include_expired`.
        settled: Vec<PendingApprovalView>,
        /// The expired entries of the store, whether or not `settled` holds them.
        expired_count: usize,
    },
    Busy,
    Unavailable,
}

/// Reads the entries of the store and closes it before returning, which releases
/// its file lock.
fn take_snapshot(ctx: &crate::DecisionContext, include_expired: bool) -> SnapshotResult {
    let store = match open_with_retry(
        &ctx.store_path,
        DEFAULT_RETRY_ATTEMPTS,
        DEFAULT_RETRY_BACKOFF,
    ) {
        Ok(s) => s,
        Err(ApprovalError::WriterLocked) => return SnapshotResult::Busy,
        Err(e) => {
            tracing::debug!(error = %e, "snapshot: store open failed");
            return SnapshotResult::Unavailable;
        }
    };
    let now_ms = match timefmt::now_unix_ms() {
        Ok(n) => n,
        Err(e) => {
            tracing::debug!(error = %e, "snapshot: clock read failed");
            return SnapshotResult::Unavailable;
        }
    };
    let snapshot = store.snapshot(now_ms);
    drop(store);

    let expired_count = snapshot.iter().filter(|v| v.expired).count();
    let (pending, settled) = crate::decision::split_snapshot(Some(ctx), snapshot, include_expired);
    SnapshotResult::Ok {
        pending,
        settled,
        expired_count,
    }
}

/// Exchanges the bootstrap token for a session; the answer is the page that
/// stores the session proof.
async fn bootstrap_get(State(state): State<ServeState>, Path(token): Path<String>) -> Response {
    let guard = state
        .auth
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    crate::presence::bootstrap_exchange(guard, &token, "/inbox")
}

/// Serves the inbox page with the current entries, or with a notice when the
/// store cannot be read.
async fn inbox_get(
    State(state): State<ServeState>,
    headers: HeaderMap,
    RawQuery(raw_query): RawQuery,
) -> Response {
    let session = match require_session(&state.auth, &headers) {
        Ok(s) => s,
        Err(resp) => return resp,
    };
    let activity_csrf = crate::auth::compute_csrf(&session.csrf_key, SESSION_ACTIVITY_NONCE);

    let include_expired = inbox_includes_expired(raw_query.as_deref(), state.include_expired);
    let (pending, settled, expired_count, unavailable) =
        match take_snapshot(&state.ctx, include_expired) {
            SnapshotResult::Ok {
                pending,
                settled,
                expired_count,
            } => (pending, settled, expired_count, false),
            // The page says that the list cannot be read. The next poll of
            // `/pending.json` that succeeds fills in the rows.
            SnapshotResult::Busy | SnapshotResult::Unavailable => (Vec::new(), Vec::new(), 0, true),
        };
    Html(render_inbox_page(
        &pending,
        &settled,
        unavailable,
        expired_count,
        include_expired,
        &activity_csrf,
        &state.identity,
    ))
    .into_response()
}

async fn pending_json(
    State(state): State<ServeState>,
    headers: HeaderMap,
    RawQuery(raw_query): RawQuery,
) -> Response {
    if let Err(resp) = require_session(&state.auth, &headers) {
        return resp;
    }
    let include_expired = inbox_includes_expired(raw_query.as_deref(), false);
    match take_snapshot(&state.ctx, include_expired) {
        SnapshotResult::Ok {
            pending,
            settled,
            expired_count,
        } => (
            StatusCode::OK,
            [(header::CONTENT_TYPE, "application/json")],
            json!({
                "pending": pending_json_value(&pending),
                "settled": pending_json_value(&settled),
                "expired_count": expired_count,
            })
            .to_string(),
        )
            .into_response(),
        SnapshotResult::Busy => store_busy(),
        SnapshotResult::Unavailable => store_unavailable(),
    }
}

/// Serves the detail page of one entry.
///
/// The view and the [`approval_view_digest`] on the page come from one store
/// handle. The digest that an approve sends back is therefore the digest of the
/// entry that the page shows.
async fn approval_detail_get(
    State(state): State<ServeState>,
    headers: HeaderMap,
    Path(nonce): Path<String>,
) -> Response {
    let session = match require_session(&state.auth, &headers) {
        Ok(s) => s,
        Err(resp) => return resp,
    };

    if let Some(presence) = &state.presence {
        return crate::presence::detail(presence, &session, &nonce);
    }
    let store = match open_with_retry(
        &state.ctx.store_path,
        DEFAULT_RETRY_ATTEMPTS,
        DEFAULT_RETRY_BACKOFF,
    ) {
        Ok(s) => s,
        Err(ApprovalError::WriterLocked) => {
            return busy_page(&state.identity, TRUST_LINE_LOOPBACK);
        }
        Err(e) => {
            tracing::debug!(error = %e, "detail: store open failed");
            return store_unavailable();
        }
    };
    let now_ms = match timefmt::now_unix_ms() {
        Ok(n) => n,
        Err(_) => return store_unavailable(),
    };

    let view = store
        .snapshot(now_ms)
        .into_iter()
        .find(|v| v.approval_nonce == nonce);

    let Some(view) = view else {
        return Html(render_not_found_page(&state.identity, TRUST_LINE_LOOPBACK)).into_response();
    };

    // An attested entry shows its approval again, so the operator can recover a
    // lost success response.
    let consent = state.ctx.attested_consent_state(&store, &nonce);
    let view_digest = store
        .get(&nonce)
        .and_then(|entry| approval_view_digest(entry, &state.ctx.context.binding()).ok())
        .map(|digest| stellar_agent_core::hex::encode(&digest));
    // The page offers a revocation only to the operating-system user that owns
    // the entry.
    let revocation_identity = stellar_agent_core::approval::process_uid_for_attestation()
        .is_ok_and(|uid| {
            stellar_agent_core::approval::load_and_validate_entry(
                &store,
                &nonce,
                &stellar_agent_core::approval::ApproverIdentity::OsUid(uid),
                &[],
            )
            .is_ok()
        });
    drop(store);

    let csrf = crate::auth::compute_csrf(&session.csrf_key, &nonce);
    let activity_csrf = crate::auth::compute_csrf(&session.csrf_key, SESSION_ACTIVITY_NONCE);
    let revocation = if revocation_identity && view.awaits_decision() {
        state.ctx.revocation_control(&nonce).0
    } else {
        RevocationControl::Absent
    };
    if revocation == RevocationControl::Revoked {
        return Html(render_blocked_page(&state.identity, TRUST_LINE_LOOPBACK)).into_response();
    }
    let page = render_detail_page_with(
        &view,
        &state.ctx.context,
        &csrf,
        &consent,
        view_digest.as_deref(),
        &state.identity,
        DetailSurface::Loopback {
            activity_csrf_hex: &activity_csrf,
            decisions: true,
        },
    );
    let page = if revocation == RevocationControl::Offered {
        with_revocation_control(
            &page,
            &json!({
                "nonce": nonce, "csrf": csrf,
                "storageKey": crate::auth::SessionPurpose::Inbox.proof_storage_key(),
            }),
        )
    } else {
        page
    };
    Html(page).into_response()
}

async fn revoke_post(
    State(state): State<ServeState>,
    headers: HeaderMap,
    Path(nonce): Path<String>,
) -> Response {
    if let Err(response) = authorize_mutation(&state.auth, &headers, &nonce) {
        return response;
    }
    if let Some(presence) = &state.presence {
        presence.discard(&nonce);
    }
    outcome_to_response(apply_decision(
        &state.ctx,
        Decision::Revoke { nonce },
        RequestIdentity::Local,
    ))
}

async fn revoke_js(State(state): State<ServeState>, headers: HeaderMap) -> Response {
    session_asset(
        &*state.auth,
        &headers,
        "application/javascript; charset=utf-8",
        web::REVOKE_JS,
    )
}

async fn revoke_css(State(state): State<ServeState>, headers: HeaderMap) -> Response {
    session_asset(
        &*state.auth,
        &headers,
        "text/css; charset=utf-8",
        web::REVOKE_CSS,
    )
}

/// Attests the entry, or activates the grant of a toolset gate.
///
/// The body `{"view_digest":"<hex>"}` returns the digest from the detail page.
/// For an entry that could be approved, a missing, malformed or stale digest
/// answers `409` `approval.presence_changed` and attests nothing. A protected
/// inbox refuses this route, because its consent needs a passkey assertion.
async fn approve_post(
    State(state): State<ServeState>,
    headers: HeaderMap,
    Path(nonce): Path<String>,
    body: Bytes,
) -> Response {
    if let Err(resp) = authorize_mutation(&state.auth, &headers, &nonce) {
        return resp;
    }
    let outcome = apply_decision(
        &state.ctx,
        Decision::Approve {
            nonce,
            shown_view_digest: shown_view_digest(&body),
        },
        RequestIdentity::Local,
    );
    outcome_to_response(outcome)
}

async fn reject_post(
    State(state): State<ServeState>,
    headers: HeaderMap,
    Path(nonce): Path<String>,
) -> Response {
    if let Err(resp) = authorize_mutation(&state.auth, &headers, &nonce) {
        return resp;
    }
    if let Some(presence) = &state.presence {
        presence.discard(&nonce);
    }
    let outcome = apply_decision(
        &state.ctx,
        Decision::Reject { nonce },
        RequestIdentity::Local,
    );
    outcome_to_response(outcome)
}

/// Extends the idle limit of the session, never the absolute limit.
///
/// The page sends it only after a user interaction, so background polling does
/// not keep a session open.
async fn session_activity_post(State(state): State<ServeState>, headers: HeaderMap) -> Response {
    match authorize_mutation(&state.auth, &headers, SESSION_ACTIVITY_NONCE) {
        Ok(()) => StatusCode::NO_CONTENT.into_response(),
        Err(resp) => resp,
    }
}

/// Served without a session: the bytes are fixed and carry no secret.
async fn session_bootstrap_js() -> Response {
    (
        StatusCode::OK,
        [(
            header::CONTENT_TYPE,
            "application/javascript; charset=utf-8",
        )],
        web::SESSION_BOOTSTRAP_JS,
    )
        .into_response()
}

async fn app_shared_js(State(state): State<ServeState>, headers: HeaderMap) -> Response {
    session_asset(
        &*state.auth,
        &headers,
        "application/javascript; charset=utf-8",
        web::APP_SHARED_JS,
    )
}

async fn app_js(State(state): State<ServeState>, headers: HeaderMap) -> Response {
    session_asset(
        &*state.auth,
        &headers,
        "application/javascript; charset=utf-8",
        web::APP_JS,
    )
}

/// What the owner reads when a decision or a block finds nothing left to decide.
const CLOSED_MESSAGE: &str = "This request is no longer open.";

/// The answer `status` with its sentence for the owner, and with the attestation
/// of a rule proposal.
///
/// The page shows the attestation with its own instruction, so that sentence only
/// confirms the approval.
fn consent_body(status: &str, consent: ConsentState) -> serde_json::Value {
    match consent {
        ConsentState::NotSettled => json!({ "status": status, "message": CLOSED_MESSAGE }),
        ConsentState::Settled => json!({ "status": status, "message": APPROVED_MESSAGE }),
        ConsentState::SettledWithAttestation(attestation) => {
            json!({ "status": status, "message": "Approved.", "attestation": attestation })
        }
    }
}

/// The JSON response of an [`Outcome`], shared by both approval listeners.
///
/// Every `200` answer carries a `message`, which the page shows to the owner.
/// Status `200` does not mean that the decision took effect: an expired, absent,
/// blocked or already resolved entry also answers it. The caller reads `status`
/// in the body.
pub fn outcome_to_response(outcome: Outcome) -> Response {
    let (status, body) = match outcome {
        Outcome::Revocation(view) => {
            let message = if view.is_revoked() {
                BLOCKED_MESSAGE
            } else {
                CLOSED_MESSAGE
            };
            (
                StatusCode::OK,
                json!({"status": "revocation", "message": message, "view": view}),
            )
        }
        Outcome::RevocationRefused(error) => (
            StatusCode::CONFLICT,
            json!({"error": error.code, "message": error.message}),
        ),
        Outcome::Attested {
            attestation,
            expires_at_unix_ms,
        } => {
            let mut body = consent_body("attested", ConsentState::settled(attestation));
            body["expires_at_unix_ms"] = expires_at_unix_ms.into();
            (StatusCode::OK, body)
        }
        Outcome::GrantActive => (
            StatusCode::OK,
            consent_body("grant_active", ConsentState::Settled),
        ),
        Outcome::Rejected => (
            StatusCode::OK,
            json!({
                "status": "rejected",
                "message": "Rejected. The wallet does not carry out this request.",
            }),
        ),
        Outcome::AlreadyResolved { consent } => {
            (StatusCode::OK, consent_body("already_resolved", consent))
        }
        Outcome::Expired => (
            StatusCode::OK,
            json!({
                "status": "expired",
                "message": "This request has expired. Ask your agent to make it again.",
            }),
        ),
        Outcome::BindingMismatch => (
            StatusCode::OK,
            json!({"status": "binding_mismatch", "message": "this request belongs to another profile or network"}),
        ),
        Outcome::UserMismatch => (
            StatusCode::OK,
            json!({
                "status": "user_mismatch",
                "message": "this approval was created by a different OS user; \
                            run `approve serve` as the same OS user as the \
                            wallet's MCP server process",
            }),
        ),
        Outcome::NotFound => (
            StatusCode::OK,
            consent_body("not_found", ConsentState::NotSettled),
        ),
        Outcome::Revoked => (
            StatusCode::OK,
            json!({"status": "revoked", "message": BLOCKED_MESSAGE}),
        ),
        Outcome::PolicyResigned => {
            let error = stellar_agent_core::error::ValidationError::OperationPolicyResigned;
            (
                StatusCode::CONFLICT,
                json!({"status": "policy_resigned", "error": error.code(), "message": error.to_string()}),
            )
        }
        Outcome::EnrolledSignerMismatch => (
            StatusCode::CONFLICT,
            json!({
                "status": "enrolled_signer_mismatch",
                "error": stellar_agent_core::error::ENROLLED_SIGNER_MISMATCH_CODE,
                "message": stellar_agent_core::error::ENROLLED_SIGNER_MISMATCH_MESSAGE,
            }),
        ),
        Outcome::WrongKind => (
            StatusCode::CONFLICT,
            json!({"status": "wrong_kind", "error": "approval.wrong_kind"}),
        ),
        Outcome::Inconsistent => (
            StatusCode::CONFLICT,
            json!({
                "status": "inconsistent",
                "error": "approval.entry_inconsistent",
                "message": crate::templates::INCONSISTENT_REJECT_MESSAGE,
            }),
        ),
        Outcome::Unauthorized => (StatusCode::FORBIDDEN, json!({ "status": "unauthorized" })),
        Outcome::Busy => return store_busy(),
        Outcome::Unavailable => (
            StatusCode::SERVICE_UNAVAILABLE,
            json!({ "status": "unavailable", "retriable": false }),
        ),
        // The policy-state lock, the credential store and the pending store of
        // a consent route share this code when they are busy.
        Outcome::PresenceRefused { code, .. }
            if code == stellar_agent_core::ApprovalFailure::PresencePolicyBusy.code() =>
        {
            return store_busy();
        }
        Outcome::PresenceRefused { code, message } => (
            crate::presence::refusal_status_of_code(code),
            json!({ "error": code, "message": message }),
        ),
    };
    (
        status,
        [(header::CONTENT_TYPE, "application/json")],
        body.to_string(),
    )
        .into_response()
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, reason = "route test fixture assertions")]
    #[tokio::test]
    async fn wrong_kind_and_inconsistent_answer_conflict() {
        use crate::decision::Outcome;
        for (outcome, status, code) in [
            (Outcome::WrongKind, "wrong_kind", "approval.wrong_kind"),
            (
                Outcome::Inconsistent,
                "inconsistent",
                "approval.entry_inconsistent",
            ),
        ] {
            let response = super::outcome_to_response(outcome);
            assert_eq!(response.status(), axum::http::StatusCode::CONFLICT);
            let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
                .await
                .unwrap();
            let value: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
            assert_eq!(value["status"], status);
            assert_eq!(value["error"], code);
        }
    }

    /// Each answer keeps its status and adds the sentence that the page shows.
    #[tokio::test]
    async fn every_answer_to_a_decision_carries_its_sentence() {
        use crate::ConsentState;
        use crate::decision::{Outcome, RevocationView};
        const APPROVED: &str =
            "Approved. Tell your agent to go on. If you ran a command yourself, run it again.";
        const CLOSED: &str = "This request is no longer open.";
        const BLOCKED: &str = "Blocked. This request can no longer be approved.";
        let attested = |attestation: Option<&str>| Outcome::Attested {
            attestation: attestation.map(str::to_owned),
            expires_at_unix_ms: 7,
        };
        let resolved = |consent| Outcome::AlreadyResolved { consent };
        let recorded = |state: &str| {
            Outcome::Revocation(Box::new(RevocationView {
                business_id: None,
                state: state.to_owned(),
                expired: false,
                waiting_expires_at_ms: 7,
                execution_expires_at_ms: None,
                consent_at_ms: None,
                revoked_at_ms: None,
                closed_at_ms: None,
                audit_row: None,
            }))
        };
        for (outcome, status, message) in [
            (attested(None), "attested", APPROVED),
            (attested(Some("BLOB")), "attested", "Approved."),
            (Outcome::GrantActive, "grant_active", APPROVED),
            (
                Outcome::Rejected,
                "rejected",
                "Rejected. The wallet does not carry out this request.",
            ),
            (
                resolved(ConsentState::NotSettled),
                "already_resolved",
                CLOSED,
            ),
            (
                resolved(ConsentState::Settled),
                "already_resolved",
                APPROVED,
            ),
            (
                resolved(ConsentState::SettledWithAttestation("BLOB".to_owned())),
                "already_resolved",
                "Approved.",
            ),
            (
                Outcome::Expired,
                "expired",
                "This request has expired. Ask your agent to make it again.",
            ),
            (Outcome::NotFound, "not_found", CLOSED),
            (Outcome::Revoked, "revoked", BLOCKED),
            (recorded("revoked"), "revocation", BLOCKED),
            (recorded("expired"), "revocation", CLOSED),
        ] {
            let response = super::outcome_to_response(outcome);
            assert_eq!(response.status(), StatusCode::OK, "{status}");
            let bytes = to_bytes(response.into_body(), usize::MAX).await.unwrap();
            let body: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
            assert_eq!(body["status"], status);
            assert_eq!(body["message"], message, "{status}");
        }
    }

    use axum::{
        body::to_bytes,
        http::{Request, StatusCode, header},
    };
    use stellar_agent_core::approval::PendingApprovalStore;
    use tower::ServiceExt as _;

    #[tokio::test]
    #[serial_test::serial]
    async fn approve_route_reports_binding_mismatch() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let h = crate::tests::Harness::new("binding-mismatch-route");
        let definition = stellar_agent_core::approval::ContextRuleProposalSnapshot::new(
            stellar_agent_core::approval::RuleProposalContextType::Default,
            "rule".to_owned(),
            None,
            vec![stellar_agent_core::approval::RuleProposalSigner::delegated(
                "GAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA".to_owned(),
                true,
            )],
            vec![],
            vec![0],
            false,
            false,
        );
        let entry = stellar_agent_core::approval::PendingApproval::new_rule_proposal_pending(
            "CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA".to_owned(),
            "Public Global Stellar Network ; September 2015".to_owned(),
            "stellar:mainnet".to_owned(),
            definition,
            "rule".to_owned(),
            stellar_agent_core::approval::process_uid_for_attestation().unwrap(),
            stellar_agent_core::approval::DEFAULT_TTL_MS,
        )
        .unwrap();
        let nonce = h.insert(entry);
        let cookie = h.bootstrap().await;
        let request = Request::builder()
            .method("POST")
            .uri(format!("/approval/{nonce}/approve"))
            .header(header::HOST, "127.0.0.1:8080")
            .header(header::ORIGIN, "http://127.0.0.1:8080")
            .header(header::COOKIE, cookie)
            .header("x-stellar-approval-csrf", h.csrf_for(&nonce))
            .header("x-session-proof", h.proof())
            .body(h.view_digest_body(&nonce))
            .unwrap();
        let response = h.router().oneshot(request).await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let bytes = to_bytes(response.into_body(), 16 * 1024).await.unwrap();
        let body: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(body["status"], "binding_mismatch");
        assert_eq!(
            body["message"],
            "this request belongs to another profile or network"
        );
        let store = PendingApprovalStore::open(h.store_path.clone()).unwrap();
        assert!(store.get(&nonce).unwrap().attestation_blob_b64.is_none());
    }
}
