//! Routes and handlers of the remote-approval server.
//!
//! [`build_router`] serves a standard-testnet listener and [`signed_router`] a signed origin.
//! The consent routes of a signed origin are those of [`stellar_agent_approval_ui::presence`],
//! which check each request through the [`RemoteServeState`] gate below.
//!
//! | Route | Listener | Needs |
//! |-------|----------|-------|
//! | `GET /` | both | nothing |
//! | `GET /static/login.js` | testnet | nothing |
//! | `GET /static/signed-login.js` | signed | nothing |
//! | `POST /login/challenge` | both | rate limit |
//! | `POST /login/assertion` | both | rate limit and an outstanding login challenge |
//! | `GET /enroll` | testnet | rate limit |
//! | `GET /static/enroll.js` | testnet | nothing |
//! | `GET /approvals/{nonce}` | signed | nothing; without a session it shows the login page |
//! | `GET /inbox`, `GET /pending.json` | both | session |
//! | `GET /static/app-shared.js`, `GET /static/app.js` | both | session |
//! | `GET /approval/{nonce}` | testnet | session |
//! | `POST /approval/{nonce}/challenge` | testnet | session and CSRF value |
//! | `POST /approval/{nonce}/decision` | testnet | session, CSRF value and fresh assertion |
//!
//! # What a refusal reveals
//!
//! - On routes that require a session, a missing, invalid or expired one answers a bare `404` at the first check.
//!   A failed credential authorization does too. `approval_link_get` shows the login page instead.
//!   `admitted_mutation` checks the CSRF value in between, so a wrong one answers `403` first.
//!   A signed challenge or cancellation checks the session again; one lost in between answers `409`.
//! - A login or testnet decision that does not verify gets `400` `webauthn_assertion_invalid`.
//!   At the login, an unknown, removed or unlisted credential therefore looks like a bad signature.
//! - A lock that stays held through a bounded wait gets a `503`, and the session stays.
//!   A page load gets [`busy_page`], which loads itself again, and every other request [`store_busy`].
//!   The inbox page shows a notice instead of its rows while the approval store cannot be read.
//!
//! # Locks
//!
//! No handler holds the lock of a session, challenge or rate-limit value while it reads a file.
//! A request that needs the policy-state lock takes it before the credential store and the approval store.

use std::time::Duration;

use axum::{
    Router,
    extract::{Path, State},
    http::{HeaderMap, HeaderValue, StatusCode, header},
    response::{Html, IntoResponse, Response},
    routing::{get, post},
};
use serde_json::json;

use stellar_agent_approval_ui::{
    ConsentState, Decision, RequestIdentity, apply_decision, busy_page, consent_changed,
    is_policy_busy, pending_json_value, shown_view_digest, store_busy,
};
use stellar_agent_core::approval::error::ApprovalError;
use stellar_agent_core::approval::operator_credentials::OperatorApprovalCredentialStore;
use stellar_agent_core::approval::presence_policy::PolicyAdmission;
use stellar_agent_core::approval::user_id::{ApproverIdentity, VerifiedPasskeyAssertion};
use stellar_agent_core::approval::{
    PendingApprovalView, PresenceApprovalCredential, approval_view_digest, store_busy_or,
};
use stellar_agent_core::timefmt;
use stellar_agent_loopback_http::brand::TRUST_LINE_SELF_HOSTED;

use crate::challenge_store::derive_action_challenge;
use crate::open_store;
use crate::session::{
    CSRF_HEADER_NAME, SessionState, compute_csrf, session_cookie_value, session_set_cookie_header,
    verify_csrf,
};
use crate::templates::{
    render_detail_page, render_enroll_page, render_inbox_page, render_login_page,
    render_message_page, render_not_found_page,
};
use crate::verify::verify_wire_assertion;
use crate::web;
use crate::wire::{ActionAssertionRequest, LoginAssertionRequest};
use crate::{RemoteServeState, SignedListener};
use stellar_agent_approval_ui::CSRF_HEADER_NAME as CONSENT_CSRF_HEADER_NAME;

/// Longest wait of a login or testnet decision for the credential-store lock.
///
/// It exceeds the store's default of 80 ms, so concurrent assertions can queue instead of failing.
const ASSERTION_LOCK_TIMEOUT: Duration = Duration::from_secs(2);

/// The standard-testnet routes, without the layers that [`crate::build_router`] adds.
pub(crate) fn build_router(
    context: std::sync::Arc<stellar_agent_approval_ui::DecisionContext>,
) -> Router<RemoteServeState> {
    Router::new()
        .route("/", get(login_page_get))
        .route("/static/login.js", get(login_js_get))
        .route("/login/challenge", post(login_challenge_post))
        .route("/login/assertion", post(login_assertion_post))
        .route("/enroll", get(enroll_page_get))
        .route("/static/enroll.js", get(enroll_js_get))
        .route("/inbox", get(inbox_get))
        .route("/pending.json", get(pending_json))
        .route("/approval/{nonce}", get(approval_detail_get))
        .route("/approval/{nonce}/challenge", post(action_challenge_post))
        .route(
            "/approval/{nonce}/decision",
            post(action_decision_post).layer(axum::Extension(context)),
        )
        .route("/static/app-shared.js", get(app_shared_js_get))
        .route("/static/app.js", get(app_js_get))
}

/// The login, inbox and script routes of a signed origin, which the caller merges with the consent routes.
///
/// It has no enrollment page: [`crate::enroll_listener`] runs a signed-origin enrollment.
pub(crate) fn signed_router() -> Router<RemoteServeState> {
    Router::new()
        .route("/", get(login_page_get))
        .route("/static/signed-login.js", get(login_js_get))
        .route("/login/challenge", post(login_challenge_post))
        .route("/login/assertion", post(login_assertion_post))
        .route("/approvals/{nonce}", get(approval_link_get))
        .route("/inbox", get(inbox_get))
        .route("/pending.json", get(pending_json))
        .route("/static/app-shared.js", get(app_shared_js_get))
        .route("/static/app.js", get(app_js_get))
}

impl stellar_agent_approval_ui::presence::ConsentSessionGate for RemoteServeState {
    type Session = SessionState;

    fn session(&self, headers: &HeaderMap) -> Result<SessionState, Response> {
        require_session(self, headers)
    }

    fn authorize_mutation(&self, headers: &HeaderMap, nonce: &str) -> Result<(), Response> {
        let session = require_session(self, headers)?;
        require_csrf(&session, headers, CONSENT_CSRF_HEADER_NAME, nonce)
    }

    fn session_key(&self, session: &SessionState) -> String {
        session.session_id.to_hex()
    }

    fn csrf(&self, session: &SessionState, nonce: &str) -> String {
        compute_csrf(&session.csrf_key, nonce)
    }

    fn verified(
        &self,
        presence: &stellar_agent_core::approval::VerifiedPresence,
    ) -> Result<(), stellar_agent_core::WalletError> {
        verified_under(self, presence, None)
    }

    fn admitted_mutation(
        &self,
        headers: &HeaderMap,
        nonce: &str,
        admit: &dyn Fn() -> Result<PolicyAdmission, Response>,
    ) -> Result<(SessionState, PolicyAdmission), Response> {
        // Cookie and CSRF come first, so an unauthenticated request never takes the policy lock.
        let session = live_session(self, headers)?;
        require_csrf(&session, headers, CONSENT_CSRF_HEADER_NAME, nonce)?;
        let admission = admit()?;
        match authorize(self, &session.credential_id_b64url, Some(&admission)) {
            Authorization::Admitted => Ok((session, admission)),
            Authorization::Busy => Err(store_busy()),
            Authorization::Refused => {
                drop_session(self, &session);
                Err(not_found())
            }
        }
    }

    fn verified_admitted(
        &self,
        presence: &stellar_agent_core::approval::VerifiedPresence,
        admission: &PolicyAdmission,
    ) -> Result<(), stellar_agent_core::WalletError> {
        verified_under(self, presence, Some(admission))
    }
}

/// Accepts a verified presence while the current policy lists its credential with the same key,
/// and records its counter.
///
/// A policy-state or credential-store lock that stays held through its bounded wait refuses as busy.
/// A counter regression refuses as invalid. Other store failures refuse as unavailable.
fn verified_under(
    state: &RemoteServeState,
    presence: &stellar_agent_core::approval::VerifiedPresence,
    admission: Option<&PolicyAdmission>,
) -> Result<(), stellar_agent_core::WalletError> {
    use stellar_agent_core::{ApprovalFailure, WalletError};
    let invalid = || WalletError::Approval(ApprovalFailure::PresenceInvalid);
    let Some(listener) = &state.listener else {
        return Err(invalid());
    };
    match policy_credential(state, listener, &presence.credential_id_b64url(), admission) {
        PolicyCredential::Listed(credential) if &credential == presence.credential() => {}
        PolicyCredential::Busy => {
            return Err(WalletError::Approval(ApprovalFailure::PresencePolicyBusy));
        }
        PolicyCredential::Listed(_) | PolicyCredential::Unlisted => return Err(invalid()),
    }
    state
        .operator_credentials
        .check_policy_sign_count(presence.credential(), &state.rp_id, presence.sign_count())
        .map_err(|error| match error {
            ApprovalError::SignCounterRegression { .. } => invalid(),
            error => store_busy_or(&error, |_| {
                WalletError::Approval(ApprovalFailure::PresenceUnavailable)
            }),
        })
}

enum PolicyCredential {
    Listed(PresenceApprovalCredential),
    /// The policy does not list it, does not match this listener, or cannot be verified.
    Unlisted,
    Busy,
}

enum Authorization {
    Admitted,
    /// The current files do not admit it, or cannot be read.
    Refused,
    Busy,
}

/// Looks up the credential `id` in the current policy of `listener`.
///
/// The caller must distinguish `Busy` from `Unlisted`: only `Unlisted` ends a session.
/// A request that holds `admission` reads through it and takes no second lock.
fn policy_credential(
    state: &RemoteServeState,
    listener: &SignedListener,
    id: &str,
    admission: Option<&PolicyAdmission>,
) -> PolicyCredential {
    let loaded = match admission {
        Some(admission) => listener.authority.load_admitted(admission),
        None => listener.authority.load_current_compare_only(),
    };
    match loaded {
        Ok(current) => listed_credential(state, &current, id)
            .map_or(PolicyCredential::Unlisted, |listed| {
                PolicyCredential::Listed(listed)
            }),
        Err(error) if is_policy_busy(&error) => PolicyCredential::Busy,
        Err(_) => PolicyCredential::Unlisted,
    }
}

/// The policy-state guard of a signed-origin login; `None` on standard testnet.
///
/// The login takes it before it consumes the challenge and holds it until the session is stored.
/// No writer can therefore change the policy pin between the check and the session.
/// A busy lock leaves the challenge, the counter and the session unchanged; the rate-limit token is spent.
/// Each policy read under the guard still verifies the file.
#[allow(
    clippy::result_large_err,
    reason = "the Err variant is the ready-to-return Response for the refusal"
)]
fn signed_admission(state: &RemoteServeState) -> Result<Option<PolicyAdmission>, Response> {
    let Some(listener) = &state.listener else {
        return Ok(None);
    };
    match listener.authority.admit() {
        Ok(admission) => Ok(Some(admission)),
        Err(error) if is_policy_busy(&error) => Err(store_busy()),
        Err(_) => Err(assertion_invalid()),
    }
}

/// The credential `id` of `current`, when that policy still authorizes this listener.
fn listed_credential(
    state: &RemoteServeState,
    current: &stellar_agent_core::approval::CurrentPresencePolicy,
    id: &str,
) -> Option<PresenceApprovalCredential> {
    if !crate::current_listener_matches(state, current) {
        return None;
    }
    let body = current.policy().protections()?;
    body.approval_credentials
        .iter()
        .find(|credential| credential.credential_id_b64url() == id)
        .cloned()
}

/// Records the counter of a verified assertion.
///
/// The wait for the store lock runs on the blocking pool, so it does not stall other requests.
/// `policy_key` selects the counter of a policy credential instead of that of an enrolled one.
///
/// A counter regression and a removed enrollment answer like an invalid assertion.
/// A lock timeout answers `store_busy`. Other store failures answer `store_unavailable`.
/// The challenge is spent by then, so a retry needs a new one.
#[allow(
    clippy::result_large_err,
    reason = "the Err variant is the ready-to-return Response for the counter failure"
)]
async fn record_counter(
    state: &RemoteServeState,
    credential_id: &str,
    policy_key: Option<PresenceApprovalCredential>,
    sign_count: u32,
) -> Result<(), Response> {
    let store =
        OperatorApprovalCredentialStore::new(state.operator_credentials.path().to_path_buf())
            .with_write_lock_timeout(ASSERTION_LOCK_TIMEOUT);
    let rp_id = state.rp_id.clone();
    let credential_id = credential_id.to_owned();
    match tokio::task::spawn_blocking(move || match policy_key {
        Some(credential) => store.check_policy_sign_count(&credential, &rp_id, sign_count),
        None => store.update_sign_count(&credential_id, sign_count),
    })
    .await
    {
        Ok(Ok(())) => Ok(()),
        Ok(Err(ApprovalError::WriterLocked)) => Err(store_busy()),
        Ok(Err(ApprovalError::SignCounterRegression { .. } | ApprovalError::NotFound)) => {
            Err(assertion_invalid())
        }
        Ok(Err(error)) => {
            tracing::warn!(error = %error, "remote approval: sign counter not recorded");
            Err(store_unavailable())
        }
        Err(error) => {
            tracing::warn!(error = %error, "remote approval: sign counter task failed");
            Err(store_unavailable())
        }
    }
}

fn not_found() -> Response {
    StatusCode::NOT_FOUND.into_response()
}

fn json_response(status: StatusCode, body: &serde_json::Value) -> Response {
    (
        status,
        [(header::CONTENT_TYPE, "application/json")],
        body.to_string(),
    )
        .into_response()
}

fn assertion_invalid() -> Response {
    json_response(
        StatusCode::BAD_REQUEST,
        &json!({"error": "webauthn_assertion_invalid"}),
    )
}

fn csrf_rejected() -> Response {
    json_response(StatusCode::FORBIDDEN, &json!({"error": "csrf_rejected"}))
}

fn store_unavailable() -> Response {
    json_response(
        StatusCode::SERVICE_UNAVAILABLE,
        &json!({"error": "store_unavailable", "retriable": false}),
    )
}

/// Returns the live session of a request, after checking that its credential is still authorized.
///
/// Every route behind the login starts here or in `admitted_mutation`.
/// A credential that lost its authorization ends the session, so removing it takes effect at the next such request.
/// A busy policy lock answers `503` and keeps the session.
#[allow(
    clippy::result_large_err,
    reason = "the Err variant is the ready-to-return Response for the auth-boundary rejection"
)]
fn require_session(
    state: &RemoteServeState,
    headers: &HeaderMap,
) -> Result<SessionState, Response> {
    let session = live_session(state, headers)?;
    match authorize(state, &session.credential_id_b64url, None) {
        Authorization::Admitted => Ok(session),
        Authorization::Busy => Err(store_busy()),
        Authorization::Refused => {
            drop_session(state, &session);
            Err(not_found())
        }
    }
}

/// The unexpired session that the request's cookie names, without an authorization check.
#[allow(
    clippy::result_large_err,
    reason = "the Err variant is the ready-to-return Response for the auth-boundary rejection"
)]
fn live_session(state: &RemoteServeState, headers: &HeaderMap) -> Result<SessionState, Response> {
    let mut guard = lock_recovering(&state.session);

    let expired = guard.as_ref().is_some_and(SessionState::is_expired);
    if expired {
        *guard = None;
    }

    let session = guard.as_ref().ok_or_else(not_found)?;

    let cookie = session_cookie_value(headers).ok_or_else(not_found)?;
    let submitted = crate::session::OpaqueToken::from_hex(&cookie).ok_or_else(not_found)?;
    if !session.session_id.ct_eq(&submitted) {
        return Err(not_found());
    }
    Ok(session.clone())
}

/// Ends `session`, unless a newer login has replaced it.
fn drop_session(state: &RemoteServeState, session: &SessionState) {
    let mut guard = lock_recovering(&state.session);
    if guard
        .as_ref()
        .is_some_and(|live| live.session_id.ct_eq(&session.session_id))
    {
        *guard = None;
    }
}

/// Checks the credential against the current files.
///
/// A file that cannot be read refuses, but a busy policy lock is [`Authorization::Busy`].
/// Standard testnet requires the allowlist, the enrollment, the chain and the relying party to match.
/// It reads no policy and never answers [`Authorization::Busy`].
fn authorize(
    state: &RemoteServeState,
    credential_id_b64url: &str,
    admission: Option<&PolicyAdmission>,
) -> Authorization {
    if let Some(listener) = &state.listener {
        return match policy_credential(state, listener, credential_id_b64url, admission) {
            PolicyCredential::Listed(_) => Authorization::Admitted,
            PolicyCredential::Unlisted => Authorization::Refused,
            PolicyCredential::Busy => Authorization::Busy,
        };
    }
    match state
        .authority
        .require_credential(credential_id_b64url, state.chain, Some(&state.rp_id))
    {
        Ok(_) => Authorization::Admitted,
        Err(error) => {
            tracing::warn!(code = %error.code(), "remote approval: credential not authorized");
            Authorization::Refused
        }
    }
}

/// Stops a request that another origin forges with the operator's cookie, because its page cannot read the CSRF value.
///
/// The value of one entry does not authorize another.
#[allow(
    clippy::result_large_err,
    reason = "the Err variant is the ready-to-return Response for the CSRF rejection"
)]
fn require_csrf(
    session: &SessionState,
    headers: &HeaderMap,
    header_name: &str,
    nonce: &str,
) -> Result<(), Response> {
    let submitted = headers
        .get(header_name)
        .and_then(|v| v.to_str().ok())
        .ok_or_else(csrf_rejected)?;
    if verify_csrf(&session.csrf_key, nonce, submitted) {
        Ok(())
    } else {
        Err(csrf_rejected())
    }
}

/// Locks `mutex`, also after a panic in another holder: each guarded value stays valid then.
fn lock_recovering<T>(mutex: &std::sync::Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

async fn login_page_get(State(state): State<RemoteServeState>) -> Response {
    if state.listener.is_some() {
        let destination = match state.selected_nonce.as_ref() {
            None => "/inbox".to_owned(),
            Some(nonce) => match approval_destination(nonce) {
                Some(destination) => destination,
                None => return not_found(),
            },
        };
        return Html(render_login_page(
            &state.rp_id,
            &state.identity,
            crate::templates::LoginMode::Signed {
                destination: &destination,
            },
        ))
        .into_response();
    }
    Html(render_login_page(
        &state.rp_id,
        &state.identity,
        crate::templates::LoginMode::Testnet,
    ))
    .into_response()
}

/// Longest nonce accepted in a login destination; a store nonce has 22 characters.
const MAX_APPROVAL_NONCE_BYTES: usize = 64;

/// The approval page path of `nonce`, or `None` unless it has 1 to 64 base64url characters.
///
/// The check keeps the redirect and the login destination on this listener. It does not show that `nonce` names an entry.
fn approval_destination(nonce: &str) -> Option<String> {
    if nonce.is_empty()
        || nonce.len() > MAX_APPROVAL_NONCE_BYTES
        || !nonce
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_' || byte == b'-')
    {
        return None;
    }
    Some(format!("/approval/{nonce}"))
}

/// Serves the link that the command prints: the approval page with a session, else the login page that leads there.
///
/// A one-entry listener answers `404` for any other nonce.
/// A busy policy lock answers [`busy_page`], because the session may still be live.
async fn approval_link_get(
    State(state): State<RemoteServeState>,
    headers: HeaderMap,
    Path(nonce): Path<String>,
) -> Response {
    let Some(destination) = approval_destination(&nonce) else {
        return not_found();
    };
    if state
        .selected_nonce
        .as_ref()
        .is_some_and(|selected| selected.as_ref() != nonce)
    {
        return not_found();
    }
    match require_session(&state, &headers) {
        Ok(_) => return axum::response::Redirect::temporary(&destination).into_response(),
        Err(busy) if busy.status() == StatusCode::SERVICE_UNAVAILABLE => {
            return busy_page(&state.identity, TRUST_LINE_SELF_HOSTED);
        }
        Err(_) => {}
    }
    Html(render_login_page(
        &state.rp_id,
        &state.identity,
        crate::templates::LoginMode::Signed {
            destination: &destination,
        },
    ))
    .into_response()
}

async fn login_js_get() -> Response {
    (
        StatusCode::OK,
        [(
            header::CONTENT_TYPE,
            "application/javascript; charset=utf-8",
        )],
        web::LOGIN_JS,
    )
        .into_response()
}

/// Takes a token for a login request, or returns its `429` `rate_limited` answer.
///
/// Both login routes call it first, because they read files before any assertion is checked.
#[allow(
    clippy::result_large_err,
    reason = "the Err variant is the ready-to-return Response for the refusal"
)]
fn admit_login_request(state: &RemoteServeState) -> Result<(), Response> {
    if lock_recovering(&state.login_rate_limiter).try_acquire() {
        return Ok(());
    }
    Err(json_response(
        StatusCode::TOO_MANY_REQUESTS,
        &json!({"error": "rate_limited"}),
    ))
}

/// Creates a login challenge while the stored profile or policy still matches this listener.
///
/// The signed-origin load also advances the policy pin, so a policy rolled back afterwards refuses.
async fn login_challenge_post(State(state): State<RemoteServeState>) -> Response {
    if let Err(response) = admit_login_request(&state) {
        return response;
    }

    if let Some(listener) = &state.listener {
        match listener.authority.load_current() {
            Ok(current) if crate::current_listener_matches(&state, &current) => {}
            Ok(_) => return assertion_invalid(),
            Err(error) if is_policy_busy(&error) => return store_busy(),
            Err(_) => return assertion_invalid(),
        }
    } else {
        let Ok(current) = state.authority.load_current() else {
            return assertion_invalid();
        };
        if current.requirements().is_protected()
            || current.chain() != state.chain
            || current.rp_id() != state.rp_id.as_ref()
        {
            return assertion_invalid();
        }
    }
    let challenge = lock_recovering(&state.login_challenges).mint();
    let Some(challenge) = challenge else {
        return json_response(
            StatusCode::SERVICE_UNAVAILABLE,
            &json!({"error": "challenge_store_full", "retriable": true}),
        );
    };

    json_response(
        StatusCode::OK,
        &json!({
            "challenge": base64_url(&challenge),
            "rp_id": &*state.rp_id,
        }),
    )
}

/// Verifies a login assertion and replaces the live session.
///
/// The order is authorization, single-use challenge, signature, counter, authorization again.
/// The challenge is spent before the signature check, so the same assertion cannot be tried twice.
/// A counter that was recorded stays recorded when the second authorization refuses.
async fn login_assertion_post(
    State(state): State<RemoteServeState>,
    body: axum::body::Bytes,
) -> Response {
    if let Err(response) = admit_login_request(&state) {
        return response;
    }
    let Ok(request) = serde_json::from_slice::<LoginAssertionRequest>(&body) else {
        return assertion_invalid();
    };

    let credential_id = request.assertion.id.clone();
    let admission = match signed_admission(&state) {
        Ok(admission) => admission,
        Err(response) => return response,
    };
    let policy_key = match &state.listener {
        Some(listener) => {
            match policy_credential(&state, listener, &credential_id, admission.as_ref()) {
                PolicyCredential::Listed(credential) => Some((listener, credential)),
                PolicyCredential::Busy => return store_busy(),
                PolicyCredential::Unlisted => return assertion_invalid(),
            }
        }
        None => {
            match authorize(&state, &credential_id, admission.as_ref()) {
                Authorization::Admitted => {}
                Authorization::Busy => return store_busy(),
                Authorization::Refused => return assertion_invalid(),
            }
            None
        }
    };
    let pubkey = if let Some((_, credential)) = &policy_key {
        *credential.public_key_sec1()
    } else {
        let Some(pubkey) = enrolled_public_key(&state, &credential_id) else {
            return assertion_invalid();
        };
        pubkey
    };

    // The value only selects a stored challenge. The signature check below
    // covers the same bytes, so the consumed challenge is the verified one.
    let Some(challenge) = challenge_from_client_data(&request.assertion.response.client_data_json)
    else {
        return assertion_invalid();
    };

    let consumed = lock_recovering(&state.login_challenges).consume(&challenge);
    if !consumed {
        return assertion_invalid();
    }

    let verified = match verify_wire_assertion(
        &request.assertion,
        &challenge,
        &state.rp_id,
        &pubkey,
        &state.expected_origin,
    ) {
        Ok(v) => v,
        Err(_) => return assertion_invalid(),
    };

    #[cfg(all(test, feature = "test-helpers"))]
    login_hook::fire(login_hook::Point::Verified);
    // A counter that does not increase can mean a cloned authenticator, so it
    // refuses the login although the signature is valid. Zero after zero passes.
    if let Err(response) = record_counter(
        &state,
        &credential_id,
        policy_key
            .as_ref()
            .map(|(_, credential)| credential.clone()),
        verified.sign_count,
    )
    .await
    {
        return response;
    }

    #[cfg(all(test, feature = "test-helpers"))]
    login_hook::fire(login_hook::Point::Counted);
    // The credential can be removed while the counter write waits for its lock.
    match &policy_key {
        Some((listener, credential)) => {
            match policy_credential(&state, listener, &credential_id, admission.as_ref()) {
                PolicyCredential::Listed(current) if current == *credential => {}
                PolicyCredential::Busy => return store_busy(),
                PolicyCredential::Listed(_) | PolicyCredential::Unlisted => {
                    return assertion_invalid();
                }
            }
        }
        None => match authorize(&state, &credential_id, admission.as_ref()) {
            Authorization::Admitted => {}
            Authorization::Busy => return store_busy(),
            Authorization::Refused => return assertion_invalid(),
        },
    }
    let session = SessionState::generate(credential_id);
    let cookie_value = session.session_id.to_hex();
    *lock_recovering(&state.session) = Some(session);
    drop(admission);

    let mut resp = json_response(StatusCode::OK, &json!({"status": "logged_in"}));
    if let Ok(hv) = HeaderValue::from_str(&session_set_cookie_header(&cookie_value)) {
        resp.headers_mut().insert(header::SET_COOKIE, hv);
    }
    resp
}

#[cfg(all(test, feature = "test-helpers"))]
pub(crate) mod login_hook {
    //! Runs a test action at two points of a verified login, standing in for
    //! a writer or an operator that acts during the verification.

    use std::cell::RefCell;

    /// Where the login runs the action.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub(crate) enum Point {
        /// The assertion verified; the counter is not yet recorded.
        Verified,
        /// The counter is recorded; the final authorization read follows.
        Counted,
    }

    type Action = (Point, Box<dyn FnOnce()>);

    thread_local! {
        static HOOK: RefCell<Option<Action>> = const { RefCell::new(None) };
    }

    /// Installs `action` for the next login on this thread that reaches
    /// `point`.
    pub(crate) fn install(point: Point, action: impl FnOnce() + 'static) {
        HOOK.with(|hook| *hook.borrow_mut() = Some((point, Box::new(action))));
    }

    pub(super) fn fire(point: Point) {
        let action = HOOK.with(|hook| {
            let mut slot = hook.borrow_mut();
            if slot.as_ref().is_some_and(|(at, _)| *at == point) {
                slot.take().map(|(_, action)| action)
            } else {
                None
            }
        });
        if let Some(action) = action {
            action();
        }
    }
}

fn challenge_from_client_data(client_data_json_b64url: &str) -> Option<[u8; 32]> {
    use base64::Engine as _;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    let raw = URL_SAFE_NO_PAD.decode(client_data_json_b64url).ok()?;
    let value: serde_json::Value = serde_json::from_slice(&raw).ok()?;
    let challenge_str = value.get("challenge")?.as_str()?;
    let decoded = URL_SAFE_NO_PAD.decode(challenge_str).ok()?;
    decoded.try_into().ok()
}

fn base64_url(bytes: &[u8]) -> String {
    use base64::Engine as _;
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes)
}

fn enrolled_public_key(state: &RemoteServeState, credential_id: &str) -> Option<[u8; 65]> {
    let record = state
        .operator_credentials
        .find_by_credential_id(credential_id)
        .ok()??;
    let pubkey_bytes = base64::Engine::decode(
        &base64::engine::general_purpose::URL_SAFE_NO_PAD,
        &record.public_key_sec1_b64,
    )
    .ok()?;
    pubkey_bytes.try_into().ok()
}

/// Serves the page that creates a passkey for this listener.
///
/// It runs without a session, because no credential exists before the first enrollment.
/// The page only displays the values: no route of this server accepts a new credential, and the
/// enrollment runs on the wallet host.
async fn enroll_page_get(State(state): State<RemoteServeState>) -> Response {
    let allowed = lock_recovering(&state.login_rate_limiter).try_acquire();
    if !allowed {
        return (
            StatusCode::TOO_MANY_REQUESTS,
            Html(render_message_page(
                "Too many requests",
                "Too many requests. Wait a moment and try again.",
                &state.identity,
            )),
        )
            .into_response();
    }
    Html(render_enroll_page(
        &state.rp_id,
        state.authority.profile_name(),
        &state.identity,
    ))
    .into_response()
}

async fn enroll_js_get() -> Response {
    (
        StatusCode::OK,
        [(
            header::CONTENT_TYPE,
            "application/javascript; charset=utf-8",
        )],
        web::ENROLL_JS,
    )
        .into_response()
}

enum SnapshotResult {
    Ok {
        /// The entries that await a decision.
        pending: Vec<PendingApprovalView>,
        /// Every other unexpired entry.
        settled: Vec<PendingApprovalView>,
    },
    Busy,
    Unavailable,
}

/// Splits the unexpired entries of the store by whether they await a decision.
/// The store lock is released on return.
fn take_snapshot(ctx: &crate::RemoteContext) -> SnapshotResult {
    let store = match open_store(&ctx.store_path) {
        Ok(s) => s,
        Err(ApprovalError::WriterLocked) => return SnapshotResult::Busy,
        Err(_) => return SnapshotResult::Unavailable,
    };
    let now_ms = match timefmt::now_unix_ms() {
        Ok(n) => n,
        Err(_) => return SnapshotResult::Unavailable,
    };
    let snapshot = store.snapshot(now_ms);
    drop(store);
    let (pending, settled) = stellar_agent_approval_ui::decision::split_snapshot(
        ctx.decision.as_deref(),
        snapshot,
        false,
    );
    SnapshotResult::Ok { pending, settled }
}

async fn inbox_get(State(state): State<RemoteServeState>, headers: HeaderMap) -> Response {
    match require_session(&state, &headers) {
        Ok(_) => {}
        Err(busy) if busy.status() == StatusCode::SERVICE_UNAVAILABLE => {
            return busy_page(&state.identity, TRUST_LINE_SELF_HOSTED);
        }
        Err(resp) => return resp,
    }
    let (pending, settled, unavailable) = match take_snapshot(&state.ctx) {
        SnapshotResult::Ok {
            mut pending,
            mut settled,
        } => {
            scope_snapshot(&state, &mut pending);
            scope_snapshot(&state, &mut settled);
            (pending, settled, false)
        }
        // The page still renders and says so; its poll of `/pending.json` fills in
        // the rows once the store opens.
        SnapshotResult::Busy | SnapshotResult::Unavailable => (Vec::new(), Vec::new(), true),
    };
    Html(render_inbox_page(
        &pending,
        &settled,
        unavailable,
        &state.identity,
    ))
    .into_response()
}

async fn pending_json(State(state): State<RemoteServeState>, headers: HeaderMap) -> Response {
    if let Err(resp) = require_session(&state, &headers) {
        return resp;
    }
    match take_snapshot(&state.ctx) {
        SnapshotResult::Ok {
            mut pending,
            mut settled,
        } => {
            scope_snapshot(&state, &mut pending);
            scope_snapshot(&state, &mut settled);
            json_response(
                StatusCode::OK,
                &json!({
                    "pending": pending_json_value(&pending),
                    "settled": pending_json_value(&settled),
                }),
            )
        }
        SnapshotResult::Busy => store_busy(),
        SnapshotResult::Unavailable => store_unavailable(),
    }
}

/// Keeps only the entry this listener was started for, when it serves a single one.
fn scope_snapshot(state: &RemoteServeState, entries: &mut Vec<PendingApprovalView>) {
    if let Some(nonce) = &state.selected_nonce {
        entries.retain(|entry| entry.approval_nonce == nonce.as_ref());
    }
}

/// Serves the detail page of one entry on a standard-testnet listener.
///
/// The view and its digest come from one store handle, so the digest an approve sends
/// back is that of the terms on the page.
async fn approval_detail_get(
    State(state): State<RemoteServeState>,
    headers: HeaderMap,
    Path(nonce): Path<String>,
) -> Response {
    let session = match require_session(&state, &headers) {
        Ok(s) => s,
        Err(resp) => return resp,
    };
    let store = match open_store(&state.ctx.store_path) {
        Ok(s) => s,
        Err(ApprovalError::WriterLocked) => {
            return busy_page(&state.identity, TRUST_LINE_SELF_HOSTED);
        }
        Err(_) => return store_unavailable(),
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
        drop(store);
        return Html(render_not_found_page(&state.identity)).into_response();
    };

    // An attested entry shows its approval again, so a lost success response
    // can be recovered.
    let consent = state
        .ctx
        .decision
        .as_ref()
        .map_or(ConsentState::NotSettled, |decision| {
            decision.attested_consent_state(&store, &nonce)
        });
    let view_digest = store
        .get(&nonce)
        .and_then(|entry| approval_view_digest(entry, &state.ctx.context.binding()).ok())
        .map(|digest| stellar_agent_core::hex::encode(&digest));
    drop(store);

    let csrf = compute_csrf(&session.csrf_key, &nonce);
    Html(render_detail_page(
        &view,
        &state.ctx.context,
        &csrf,
        &consent,
        view_digest.as_deref(),
        &state.identity,
    ))
    .into_response()
}

/// Serves the rendering script of the loopback inbox, so both render an entry with the same code.
async fn app_shared_js_get(State(state): State<RemoteServeState>, headers: HeaderMap) -> Response {
    if let Err(resp) = require_session(&state, &headers) {
        return resp;
    }
    (
        StatusCode::OK,
        [(
            header::CONTENT_TYPE,
            "application/javascript; charset=utf-8",
        )],
        stellar_agent_approval_ui::APP_SHARED_JS,
    )
        .into_response()
}

async fn app_js_get(State(state): State<RemoteServeState>, headers: HeaderMap) -> Response {
    if let Err(resp) = require_session(&state, &headers) {
        return resp;
    }
    (
        StatusCode::OK,
        [(
            header::CONTENT_TYPE,
            "application/javascript; charset=utf-8",
        )],
        web::APP_JS,
    )
        .into_response()
}

/// Creates the challenge of one standard-testnet decision.
///
/// An approve posts the view digest of its page. A digest that is not that of the current entry
/// refuses with `409` `approval.presence_changed`, before the page asks for a passkey.
/// A body without a well-formed digest, as for a reject, skips that comparison.
async fn action_challenge_post(
    State(state): State<RemoteServeState>,
    headers: HeaderMap,
    Path(nonce): Path<String>,
    body: axum::body::Bytes,
) -> Response {
    let session = match require_session(&state, &headers) {
        Ok(s) => s,
        Err(resp) => return resp,
    };
    if let Err(resp) = require_csrf(&session, &headers, CSRF_HEADER_NAME, &nonce) {
        return resp;
    }

    let store = match open_store(&state.ctx.store_path) {
        Ok(s) => s,
        Err(ApprovalError::WriterLocked) => return store_busy(),
        Err(_) => return store_unavailable(),
    };
    let Some(entry) = store.get(&nonce).cloned() else {
        return json_response(StatusCode::NOT_FOUND, &json!({"error": "not_found"}));
    };
    drop(store);

    let shown = shown_view_digest(&body);
    if let Some(shown) = shown
        && approval_view_digest(&entry, &state.ctx.context.binding()).ok() != Some(shown)
    {
        return outcome_to_response(consent_changed());
    }
    let rand32 = crate::challenge_store::random_32();
    let challenge =
        derive_action_challenge(&rand32, &shown.unwrap_or([0u8; 32]), &entry.approval_nonce);

    lock_recovering(&state.action_challenges).mint(challenge, entry.approval_nonce.clone(), shown);

    json_response(
        StatusCode::OK,
        &json!({ "challenge": base64_url(&challenge) }),
    )
}

/// Verifies the assertion for one standard-testnet decision and applies it.
///
/// A refusal before the challenge is consumed leaves it usable; after that the operator starts again.
/// [`apply_decision`] reads the credential's authorization again before it changes the entry.
/// An approve reads it once more after the attestation key loads, because the keyring prompt can take long.
async fn action_decision_post(
    State(state): State<RemoteServeState>,
    axum::Extension(context): axum::Extension<
        std::sync::Arc<stellar_agent_approval_ui::DecisionContext>,
    >,
    headers: HeaderMap,
    Path(nonce): Path<String>,
    body: axum::body::Bytes,
) -> Response {
    let session = match require_session(&state, &headers) {
        Ok(s) => s,
        Err(resp) => return resp,
    };
    if let Err(resp) = require_csrf(&session, &headers, CSRF_HEADER_NAME, &nonce) {
        return resp;
    }

    let Ok(request) = serde_json::from_slice::<ActionAssertionRequest>(&body) else {
        return assertion_invalid();
    };

    // Checked first, so an unknown decision word does not spend the challenge.
    if request.decision != "approve" && request.decision != "reject" {
        return json_response(StatusCode::BAD_REQUEST, &json!({"error": "bad_decision"}));
    }

    // Only the credential that logged in decides in its session. Another one
    // refuses, even when it is authorized itself.
    if request.assertion.id != session.credential_id_b64url {
        return assertion_invalid();
    }

    let Some(pubkey) = enrolled_public_key(&state, &request.assertion.id) else {
        return assertion_invalid();
    };

    let Some(challenge) = challenge_from_client_data(&request.assertion.response.client_data_json)
    else {
        return assertion_invalid();
    };

    // Spent before the signature check, and only when it was created for this entry.
    let consumed = lock_recovering(&state.action_challenges).consume(&challenge, &nonce);
    let Some(consumed) = consumed else {
        return assertion_invalid();
    };

    let verify_result = verify_wire_assertion(
        &request.assertion,
        &challenge,
        &state.rp_id,
        &pubkey,
        &state.expected_origin,
    );
    let Ok(verified) = &verify_result else {
        return assertion_invalid();
    };

    if let Err(response) =
        record_counter(&state, &request.assertion.id, None, verified.sign_count).await
    {
        return response;
    }

    // The witness names the entry the challenge was created for, and the core
    // refuses it for any other entry.
    let Some(witness) =
        VerifiedPasskeyAssertion::new_verified(nonce.clone(), verify_result.map(|_| ()))
    else {
        return assertion_invalid();
    };
    let identity =
        ApproverIdentity::from_verified_passkey_assertion(request.assertion.id.clone(), witness);

    let requester = RequestIdentity::Remote {
        identity,
        authority: std::sync::Arc::clone(&state.authority),
        chain: state.chain,
        rp_id: state.rp_id.to_string(),
    };

    // The digest is the one stored with the signed challenge, never one from
    // this request, so the assertion fixes the terms that are attested.
    let decision = if request.decision == "approve" {
        Decision::Approve {
            nonce,
            shown_view_digest: consumed.shown_view_digest,
        }
    } else {
        Decision::Reject { nonce }
    };

    let outcome = apply_decision(&context, decision, requester);
    outcome_to_response(outcome)
}

/// The response of the loopback inbox, except for the two outcomes below.
fn outcome_to_response(outcome: stellar_agent_approval_ui::Outcome) -> Response {
    use stellar_agent_approval_ui::Outcome;
    match outcome {
        // Answers like a bad signature, so the response does not reveal a removed credential.
        Outcome::Unauthorized => assertion_invalid(),
        Outcome::UserMismatch => json_response(StatusCode::OK, &json!({"status": "user_mismatch"})),
        outcome => stellar_agent_approval_ui::outcome_to_response(outcome),
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// Tests: the full ceremony, exercised through the real HTTP handlers
// ─────────────────────────────────────────────────────────────────────────────

#[cfg(all(test, feature = "test-helpers"))]
#[path = "counter_tests.rs"]
mod counter_tests;

#[cfg(all(test, feature = "test-helpers"))]
mod tests {
    #![allow(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        reason = "test-only; panics acceptable in unit tests"
    )]
    #[tokio::test]
    async fn remote_wrong_kind_and_inconsistent_answer_conflict() {
        use stellar_agent_approval_ui::Outcome;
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
        assert_eq!(
            super::outcome_to_response(Outcome::NotFound).status(),
            axum::http::StatusCode::OK
        );
    }

    /// A one-shot login destination admits a nonce path segment of at most
    /// 64 bytes.
    #[test]
    fn approval_destination_admits_at_most_64_nonce_bytes() {
        let longest = "a".repeat(64);
        assert_eq!(
            super::approval_destination(&longest),
            Some(format!("/approval/{longest}"))
        );
        assert_eq!(super::approval_destination(&"a".repeat(65)), None);
    }

    /// A handler lock recovers the guard of a mutex poisoned by a panic in
    /// another holder.
    #[test]
    fn lock_recovering_returns_the_guard_of_a_poisoned_mutex() {
        let mutex = StdMutex::new(7_u8);
        let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _guard = mutex.lock().unwrap();
            panic!("poison the mutex");
        }));
        assert!(mutex.is_poisoned());
        assert_eq!(*super::lock_recovering(&mutex), 7);
    }

    use std::sync::{Arc, Mutex as StdMutex};

    use super::counter_tests::{Holder, assert_counter, busy_body, counter_bytes};
    use super::*;
    use axum::body::{Body, to_bytes};
    use axum::http::Request;
    use base64::Engine as _;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use keyring_core::Entry as KeyringEntry;
    use serial_test::serial;
    use tempfile::TempDir;
    use tower::ServiceExt as _;

    use stellar_agent_approval_ui::DecisionContext;
    use stellar_agent_core::approval::operator_credentials::{
        OperatorApprovalCredential, OperatorApprovalCredentialStore,
    };
    use stellar_agent_core::approval::{
        ApprovalKind, DEFAULT_TTL_MS, PendingApproval, PendingApprovalStore,
    };
    use stellar_agent_core::audit_log::writer::AuditWriter;
    use stellar_agent_core::profile::schema::KeyringEntryRef;

    use crate::challenge_store::{ActionChallengeStore, LoginChallengeStore};
    use crate::rate_limit::TokenBucket;
    use crate::test_helpers::SoftwareAuthenticator;
    use crate::{PageIdentity, RemoteServeState};

    const RP_ID: &str = "wallet.test.internal";
    const ORIGIN: &str = "https://wallet.test.internal:8443";
    /// The `Host` value of [`ORIGIN`].
    const HOST: &str = "wallet.test.internal:8443";

    struct Fixture {
        records: Arc<TestRecords>,
        dir: TempDir,
        state: RemoteServeState,
        authenticator: SoftwareAuthenticator,
    }

    impl Fixture {
        fn profile_dir(&self) -> std::path::PathBuf {
            self.dir.path().join("profiles")
        }

        /// Rewrites the served profile with remote approval enabled for
        /// exactly `ids`, the way an operator edits `allowed_credentials`
        /// while the listener runs.
        fn allow(&self, ids: &[String]) {
            write_profile(&self.profile_dir(), ids);
        }

        fn audit_rows(&self, kind: &str) -> usize {
            std::fs::read_to_string(self.dir.path().join("audit.log"))
                .unwrap_or_default()
                .lines()
                .filter(|line| line.contains(&format!(r#""kind":"{kind}""#)))
                .count()
        }

        /// Enrolls a second operator credential and returns its
        /// authenticator.
        fn enroll_second(&self) -> SoftwareAuthenticator {
            let second =
                SoftwareAuthenticator::new([0x12u8; 32], URL_SAFE_NO_PAD.encode([0x43u8; 16]));
            OperatorApprovalCredentialStore::new(
                self.state.authority.credentials_path().to_path_buf(),
            )
            .enroll(OperatorApprovalCredential {
                credential_id_b64url: second.credential_id_b64url().to_owned(),
                public_key_sec1_b64: second.pubkey_uncompressed_b64(),
                rp_id: RP_ID.to_owned(),
                label: "second-device".to_owned(),
                registered_at_unix_ms: 1_750_000_000_000,
                sign_count: None,
                source: stellar_agent_core::approval::OperatorCredentialSource::Enrolled,
            })
            .unwrap();
            second
        }
    }

    /// The served profile's name.
    const PROFILE: &str = "remote-test";

    fn served_profile() -> stellar_agent_core::profile::schema::Profile {
        stellar_agent_core::profile::schema::Profile::builder_testnet(
            "svc", "default", "nonce", "default",
        )
        .build()
    }

    /// Writes the served profile to `profile_dir` with remote approval
    /// enabled for exactly `ids`.
    fn write_profile(profile_dir: &std::path::Path, ids: &[String]) {
        let mut profile = served_profile();
        profile.remote_approval = Some(
            serde_json::from_value(serde_json::json!({
                "enabled": true,
                "bind": "127.0.0.1:8443",
                "rp_id": RP_ID,
                "allowed_credentials": ids,
            }))
            .unwrap(),
        );
        stellar_agent_core::profile::loader::save_to_dir(PROFILE, &profile, profile_dir).unwrap();
    }

    fn seed_attestation_key(service: &str) -> [u8; 32] {
        let key = [0xABu8; 32];
        let entry = KeyringEntry::new(service, "default").unwrap();
        entry.set_password(&URL_SAFE_NO_PAD.encode(key)).unwrap();
        key
    }

    struct TestRecords {
        inbox_path: std::path::PathBuf,
        revoked: StdMutex<Option<std::collections::BTreeSet<String>>>,
    }
    impl stellar_agent_approval_ui::decision::ConsentRecording for TestRecords {
        fn mark_inbox(
            &self,
            views: &mut [stellar_agent_core::approval::PendingApprovalView],
        ) -> Result<(), stellar_agent_core::WalletError> {
            stellar_agent_core::approval::fixtures::mark_inbox_views(
                views,
                Some(&self.inbox_path),
                self.revoked.lock().unwrap().as_ref(),
            )
        }
        fn check_revocation(&self, _: &str) -> Result<(), stellar_agent_core::WalletError> {
            Ok(())
        }
        fn has_protected_origin(&self, _: &str) -> Result<bool, stellar_agent_core::WalletError> {
            Ok(false)
        }
        fn precheck(
            &self,
            _: &PendingApproval,
        ) -> Result<
            Option<stellar_agent_core::audit_log::EvidenceReservation>,
            stellar_agent_core::WalletError,
        > {
            Ok(None)
        }
        fn publishes(&self, _: stellar_agent_core::approval::witness::ApprovedKind) -> bool {
            false
        }
        fn complete(
            &self,
            _: stellar_agent_approval_ui::decision::VerifiedConsent,
            _: stellar_agent_approval_ui::decision::ConsentRowSource,
        ) -> Result<(), stellar_agent_core::WalletError> {
            Ok(())
        }
    }

    /// Builds a fixture with one enrolled + allowlisted operator credential.
    fn fixture(tag: &str) -> Fixture {
        stellar_agent_test_support::keyring_mock::install().unwrap();
        let dir = TempDir::new().unwrap();
        let store_path = dir.path().join("approvals.toml");
        let audit_path = dir.path().join("audit.log");
        let grant_path = dir.path().join("grants.toml");
        let operator_credentials_path = dir.path().join("operator_credentials.toml");
        let svc = format!("stellar-agent-attestation-remote-{tag}");
        seed_attestation_key(&svc);

        let credential_id = URL_SAFE_NO_PAD.encode([0x42u8; 16]);
        let authenticator = SoftwareAuthenticator::new([0x11u8; 32], credential_id.clone());

        let op_store = OperatorApprovalCredentialStore::new(operator_credentials_path.clone());
        op_store
            .enroll(OperatorApprovalCredential {
                credential_id_b64url: credential_id.clone(),
                public_key_sec1_b64: authenticator.pubkey_uncompressed_b64(),
                rp_id: RP_ID.to_owned(),
                label: "test-device".to_owned(),
                registered_at_unix_ms: 1_750_000_000_000,
                sign_count: None,
                source: stellar_agent_core::approval::OperatorCredentialSource::Enrolled,
            })
            .unwrap();

        let audit_writer = Arc::new(std::sync::Mutex::new(
            AuditWriter::open(audit_path, None).expect("open audit writer"),
        ));
        let profile_dir = dir.path().join("profiles");
        write_profile(&profile_dir, std::slice::from_ref(&credential_id));
        let records = Arc::new(TestRecords {
            inbox_path: store_path.clone(),
            revoked: StdMutex::new(Some(Default::default())),
        });
        let ctx = DecisionContext::new(
            stellar_agent_core::approval::ApprovalContext::from_profile(PROFILE, &served_profile()),
            store_path,
            KeyringEntryRef::new(svc, "default"),
            stellar_agent_core::profile::owner_key::OwnerKeyContext::for_profile_name("ui-test"),
            stellar_agent_approval_ui::decision::shared_writer(audit_writer),
            Some(grant_path),
        )
        .with_consent_recording(records.clone());

        let state = RemoteServeState {
            listener: None,
            selected_nonce: None,
            rp_id: RP_ID.into(),
            expected_origin: ORIGIN.into(),
            authority: Arc::new(
                stellar_agent_core::approval::RemoteApprovalAuthority::from_paths(
                    PROFILE.to_owned(),
                    profile_dir,
                    operator_credentials_path.clone(),
                )
                .unwrap(),
            ),
            chain: stellar_agent_core::profile::caip2::Caip2::Testnet,
            ctx: Arc::new(ctx.into()),
            operator_credentials: Arc::new(OperatorApprovalCredentialStore::new(
                operator_credentials_path,
            )),
            login_challenges: Arc::new(StdMutex::new(LoginChallengeStore::new())),
            action_challenges: Arc::new(StdMutex::new(ActionChallengeStore::new())),
            login_rate_limiter: Arc::new(StdMutex::new(TokenBucket::default())),
            session: Arc::new(StdMutex::new(None)),
            identity: Arc::new(PageIdentity::neutral()),
        };

        Fixture {
            records,
            dir,
            state,
            authenticator,
        }
    }

    fn insert_payment_entry(store_path: &std::path::Path) -> String {
        let mut store = PendingApprovalStore::open(store_path.to_path_buf()).unwrap();
        let entry = stellar_agent_core::approval::fixtures::payment_pending(
            "GAQAA5L65LSYH7CQ3VTJ7F3HHLGCL3DSLAR2Y47263D56MNNGHSQSTVY",
            "GBPXXOA5N4JYPESHAADMQKBPWZWQDQ64ZV6ZL2S3LAGW4SY7NTCMWIVL",
            "XLM",
            2_500_000,
            None,
            100,
            1_234_567,
            // Must be a well-formed process_uid (numeric ASCII / SID / stub)
            // for the store's on-reload validator, but its VALUE is
            // irrelevant to a `PasskeyCredential` identity's authorization:
            // `is_authorized_for_entry` never consults `entry.process_uid`
            // for that variant.
            "424242".to_owned(),
            DEFAULT_TTL_MS,
        );
        let nonce = entry.approval_nonce.clone();
        store
            .insert(entry, stellar_agent_core::timefmt::now_unix_ms().unwrap())
            .unwrap();
        nonce
    }

    #[tokio::test]
    #[serial_test::serial]
    async fn testnet_remote_transcript_keeps_base_bytes() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let fixture = fixture("transcript");
        let router = crate::build_router(
            fixture.state.clone(),
            fixture.state.ctx.decision.clone().unwrap(),
        );
        let mut transcript = Vec::new();
        for (method, path, origin) in [
            ("GET", "/", None),
            ("GET", "/static/login.js", None),
            ("GET", "/static/enroll.js", None),
            ("GET", "/inbox", None),
            ("GET", "/pending.json", None),
            ("GET", "/static/app.js", None),
            ("POST", "/login/assertion", Some(ORIGIN)),
            ("POST", "/login/challenge", Some("https://foreign.example")),
        ] {
            let mut request = Request::builder()
                .method(method)
                .uri(path)
                .header(header::HOST, HOST);
            if let Some(origin) = origin {
                request = request.header(header::ORIGIN, origin);
            }
            let response = router
                .clone()
                .oneshot(request.body(Body::empty()).unwrap())
                .await
                .unwrap();
            transcript.extend_from_slice(response.status().as_str().as_bytes());
            for name in [header::CONTENT_TYPE, header::CONTENT_SECURITY_POLICY] {
                if let Some(value) = response.headers().get(name) {
                    transcript.extend_from_slice(value.as_bytes());
                }
            }
            transcript
                .extend_from_slice(&to_bytes(response.into_body(), 128 * 1024).await.unwrap());
        }
        assert_transcript_fixture("testnet-transcript.txt", &transcript);
    }

    fn assert_transcript_fixture(name: &str, actual: &[u8]) {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures")
            .join(name);
        // A final framing newline keeps the captured bytes in a text fixture.
        let actual = format!("{}\n", String::from_utf8(actual.to_vec()).unwrap());
        if std::env::var("UPDATE_FIXTURES").as_deref() == Ok("1") {
            std::fs::write(&path, &actual).unwrap();
        }
        assert_eq!(
            actual,
            std::fs::read_to_string(path).unwrap(),
            "captured response bytes"
        );
    }

    /// The request log of a detail page names the route and never the
    /// approval nonce.
    #[test]
    #[serial]
    fn the_request_log_names_the_route_without_the_nonce() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let fx = fixture("request-log");
        let nonce = insert_payment_entry(&fx.state.ctx.store_path);
        let context = fx.state.ctx.decision.clone().unwrap();
        let rt = tokio::runtime::Runtime::new().unwrap();
        let cookie = rt.block_on(login(
            &build_router(context.clone()),
            &fx.state,
            &fx.authenticator,
        ));
        let router = crate::build_router(fx.state.clone(), context);
        // The request layer logs at `DEBUG`, so the capture reads every level.
        let logs = stellar_agent_test_support::log_capture::with_captured_trace_logs(|| {
            let resp = rt
                .block_on(
                    router.oneshot(
                        Request::builder()
                            .uri(format!("/approval/{nonce}"))
                            .header(header::HOST, HOST)
                            .header(header::COOKIE, cookie)
                            .body(Body::empty())
                            .unwrap(),
                    ),
                )
                .unwrap();
            assert_eq!(resp.status(), StatusCode::OK);
        });
        assert!(logs.contains("/approval/{nonce}"), "{logs}");
        assert!(!logs.contains(&nonce), "{logs}");
    }

    #[test]
    fn signed_login_template_keeps_fixture_bytes() {
        let page = render_login_page(
            "wallet.internal",
            &PageIdentity::neutral(),
            crate::templates::LoginMode::Signed {
                destination: "/approval/selected",
            },
        );
        assert!(page.contains("/static/signed-login.js"));
        assert!(!page.contains("/static/login.js"));
        assert_transcript_fixture("signed-login.html", page.as_bytes());
    }

    async fn body_json(resp: axum::response::Response) -> serde_json::Value {
        let bytes = to_bytes(resp.into_body(), 1024 * 16).await.unwrap();
        serde_json::from_slice(&bytes).unwrap()
    }

    /// Full happy-path login: mint challenge, sign, POST assertion, extract
    /// the session cookie.
    async fn login(
        router: &Router<RemoteServeState>,
        state: &RemoteServeState,
        auth: &SoftwareAuthenticator,
    ) -> String {
        let resp = router
            .clone()
            .with_state(state.clone())
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/login/challenge")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK, "challenge mint must succeed");
        let body = body_json(resp).await;
        let challenge_b64 = body["challenge"].as_str().unwrap().to_owned();
        let challenge: [u8; 32] = URL_SAFE_NO_PAD
            .decode(&challenge_b64)
            .unwrap()
            .try_into()
            .unwrap();

        let assertion = auth.sign_valid(&challenge, &state.rp_id, &state.expected_origin, 1);
        let resp = router
            .clone()
            .with_state(state.clone())
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/login/assertion")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(decision_body_login(&assertion)))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(
            resp.status(),
            StatusCode::OK,
            "login assertion must succeed"
        );
        let cookie = resp
            .headers()
            .get(header::SET_COOKIE)
            .unwrap()
            .to_str()
            .unwrap()
            .to_owned();
        // Extract just "name=value" from the full Set-Cookie header.
        cookie.split(';').next().unwrap().to_owned()
    }

    /// The shared rendering this surface serves must be the loopback crate's
    /// bytes, unmodified.
    ///
    /// Pinned at the HTTP response, not at the import: a vendored or edited
    /// copy would let the two approval surfaces present the same entry
    /// differently, which is the whole reason the file is shared. The failure
    /// mode it guards is silent. A drifted copy still parses, still loads,
    /// and only renders differently.
    #[tokio::test]
    #[serial]
    async fn served_shared_app_js_is_the_approval_ui_bytes_verbatim() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let f = fixture("shared-js");
        let router = build_router(f.state.ctx.decision.clone().unwrap());
        let cookie = login(&router, &f.state, &f.authenticator).await;

        let resp = router
            .clone()
            .with_state(f.state.clone())
            .oneshot(
                Request::builder()
                    .uri("/static/app-shared.js")
                    .header(header::COOKIE, &cookie)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let served = to_bytes(resp.into_body(), 1024 * 1024).await.unwrap();
        assert_eq!(
            served.as_ref(),
            stellar_agent_approval_ui::APP_SHARED_JS,
            "the bytes served at /static/app-shared.js must be \
             stellar_agent_approval_ui::APP_SHARED_JS, byte for byte"
        );
    }

    /// The shared asset is behind the session cookie like the rest of the
    /// post-authentication surface.
    #[tokio::test]
    #[serial]
    async fn shared_app_js_without_cookie_is_not_found() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let f = fixture("shared-js-nocookie");
        let resp = build_router(f.state.ctx.decision.clone().unwrap())
            .with_state(f.state.clone())
            .oneshot(
                Request::builder()
                    .uri("/static/app-shared.js")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::NOT_FOUND);
    }

    /// An unknown approval nonce renders the fixed page with the inbox link
    /// and without the requested value.
    #[tokio::test]
    #[serial]
    async fn unknown_approval_page_holds_no_nonce() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let f = fixture("unknown-nonce");
        let router = build_router(f.state.ctx.decision.clone().unwrap());
        let cookie = login(&router, &f.state, &f.authenticator).await;
        let resp = router
            .clone()
            .with_state(f.state.clone())
            .oneshot(
                Request::builder()
                    .uri("/approval/credmarker7AAAAAAAAAAA")
                    .header(header::COOKIE, cookie)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let bytes = to_bytes(resp.into_body(), usize::MAX).await.unwrap();
        let body = String::from_utf8(bytes.to_vec()).unwrap();
        assert!(
            body.contains("Approval ID must identify a pending approval"),
            "{body}"
        );
        assert!(body.contains(r#"href="/inbox""#), "{body}");
        assert!(!body.contains("credmarker7"), "{body}");
    }

    /// Extracts a named string field out of a `<script type="application/json"
    /// id="{island_id}">…</script>` data island embedded in rendered page
    /// HTML, the same island `/static/app.js` reads via `readIsland` in a
    /// real browser.
    fn extract_data_island_field(html: &str, island_id: &str, field: &str) -> String {
        data_island(html, island_id)[field]
            .as_str()
            .unwrap()
            .to_owned()
    }

    /// The JSON value of the data island `island_id` in rendered page HTML.
    fn data_island(html: &str, island_id: &str) -> serde_json::Value {
        let marker = format!(r#"id="{island_id}""#);
        let tag_start = html.find(&marker).expect("data island tag present");
        let content_start = html[tag_start..].find('>').unwrap() + tag_start + 1;
        let content_end = html[content_start..].find("</script>").unwrap() + content_start;
        serde_json::from_str(&html[content_start..content_end]).unwrap()
    }

    async fn html_body(resp: axum::response::Response) -> String {
        let bytes = to_bytes(resp.into_body(), 1024 * 64).await.unwrap();
        String::from_utf8(bytes.to_vec()).unwrap()
    }

    /// Fetches the detail page and extracts its CSRF value from the
    /// `#approval-data` island, the real path a browser follows before
    /// minting an action challenge.
    async fn get_csrf(
        router: &Router<RemoteServeState>,
        state: &RemoteServeState,
        cookie: &str,
        nonce: &str,
    ) -> String {
        let resp = router
            .clone()
            .with_state(state.clone())
            .oneshot(
                Request::builder()
                    .method("GET")
                    .uri(format!("/approval/{nonce}"))
                    .header(header::COOKIE, cookie)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let html = html_body(resp).await;
        extract_data_island_field(&html, "approval-data", "csrf")
    }

    /// Re-opens the approval store and asserts `nonce`'s entry was left
    /// untouched by a refused decision: no attestation minted, no rejection
    /// tombstone written. Mirrors `stellar-agent-approval-ui`'s
    /// `decision.rs` side-effect assertions for the equivalent
    /// `RequestIdentity::Local` refusal paths.
    fn assert_entry_untouched(store_path: &std::path::Path, nonce: &str) {
        let store = PendingApprovalStore::open(store_path.to_path_buf()).unwrap();
        let entry = store.get(nonce).unwrap();
        assert!(
            entry.attestation_blob_b64.is_none(),
            "a refused decision must not mint an attestation"
        );
        assert!(
            !matches!(entry.kind, ApprovalKind::Rejected { .. }),
            "a refused decision must not write a rejection tombstone"
        );
    }

    /// Fetches the detail page and extracts the view digest its
    /// `#approval-data` island carries, the value `/static/app.js` posts with
    /// an approve; `None` when the page offers no approve.
    async fn get_view_digest(
        router: &Router<RemoteServeState>,
        state: &RemoteServeState,
        cookie: &str,
        nonce: &str,
    ) -> Option<String> {
        let resp = router
            .clone()
            .with_state(state.clone())
            .oneshot(
                Request::builder()
                    .method("GET")
                    .uri(format!("/approval/{nonce}"))
                    .header(header::COOKIE, cookie)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let html = html_body(resp).await;
        data_island(&html, "approval-data")["view_digest"]
            .as_str()
            .map(str::to_owned)
    }

    /// Posts a challenge request with `view_digest` as its body, as an
    /// approve sends it, or with no body, as a reject sends it.
    async fn post_challenge(
        router: &Router<RemoteServeState>,
        state: &RemoteServeState,
        cookie: &str,
        csrf: &str,
        nonce: &str,
        view_digest: Option<&str>,
    ) -> Response {
        let body = view_digest.map_or_else(Body::empty, |digest| {
            Body::from(serde_json::json!({ "view_digest": digest }).to_string())
        });
        router
            .clone()
            .with_state(state.clone())
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri(format!("/approval/{nonce}/challenge"))
                    .header(header::COOKIE, cookie)
                    .header(CSRF_HEADER_NAME, csrf)
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(body)
                    .unwrap(),
            )
            .await
            .unwrap()
    }

    fn challenge_of(body: &serde_json::Value) -> [u8; 32] {
        URL_SAFE_NO_PAD
            .decode(body["challenge"].as_str().unwrap())
            .unwrap()
            .try_into()
            .unwrap()
    }

    /// Mints an action challenge the way the detail page does: over the
    /// view digest its island carries.
    async fn mint_action_challenge(
        router: &Router<RemoteServeState>,
        state: &RemoteServeState,
        cookie: &str,
        csrf: &str,
        nonce: &str,
    ) -> [u8; 32] {
        let view_digest = get_view_digest(router, state, cookie, nonce).await;
        let resp = post_challenge(router, state, cookie, csrf, nonce, view_digest.as_deref()).await;
        assert_eq!(
            resp.status(),
            StatusCode::OK,
            "action challenge mint must succeed"
        );
        challenge_of(&body_json(resp).await)
    }

    /// Replaces the entry under `nonce` with `entry`, which takes the same
    /// nonce, the way a same-user writer of the pending store swaps it.
    fn swap_entry(store_path: &std::path::Path, nonce: &str, mut entry: PendingApproval) {
        entry.approval_nonce = nonce.to_owned();
        let mut store = PendingApprovalStore::open(store_path.to_path_buf()).unwrap();
        assert!(store.remove(nonce).unwrap());
        store
            .insert(entry, stellar_agent_core::timefmt::now_unix_ms().unwrap())
            .unwrap();
    }

    /// A payment of `amount_stroops` with its own valid digest.
    fn payment_entry(amount_stroops: i64) -> PendingApproval {
        stellar_agent_core::approval::fixtures::payment_pending(
            "GAQAA5L65LSYH7CQ3VTJ7F3HHLGCL3DSLAR2Y47263D56MNNGHSQSTVY",
            "GBPXXOA5N4JYPESHAADMQKBPWZWQDQ64ZV6ZL2S3LAGW4SY7NTCMWIVL",
            "XLM",
            amount_stroops,
            None,
            100,
            1_234_567,
            "424242".to_owned(),
            DEFAULT_TTL_MS,
        )
    }

    /// Asserts the refusal body of a page whose request changed.
    async fn assert_presence_changed(resp: Response) {
        assert_eq!(resp.status(), StatusCode::CONFLICT);
        let body = body_json(resp).await;
        assert_eq!(body["error"], "approval.presence_changed");
        assert_eq!(
            body["message"],
            "The consent details have changed; reload the approval page and review them again."
        );
    }

    async fn post_decision(
        router: &Router<RemoteServeState>,
        state: &RemoteServeState,
        cookie: &str,
        csrf: &str,
        nonce: &str,
        body: Vec<u8>,
    ) -> Response {
        router
            .clone()
            .with_state(state.clone())
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri(format!("/approval/{nonce}/decision"))
                    .header(header::COOKIE, cookie)
                    .header(CSRF_HEADER_NAME, csrf)
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(body))
                    .unwrap(),
            )
            .await
            .unwrap()
    }

    /// A page rendered for one request, whose entry is replaced before the
    /// approve asks for a challenge, gets no challenge and so no passkey
    /// prompt; nothing is attested.
    #[test]
    #[serial]
    fn an_entry_swapped_before_the_challenge_mints_no_challenge() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let rt = tokio::runtime::Runtime::new().unwrap();
        rt.block_on(async {
            let fx = fixture("swap-before-challenge");
            let store_path = fx.state.ctx.store_path.clone();
            let nonce = insert_payment_entry(&store_path);
            let router = build_router(fx.state.ctx.decision.clone().unwrap());
            let cookie = login(&router, &fx.state, &fx.authenticator).await;
            let csrf = get_csrf(&router, &fx.state, &cookie, &nonce).await;
            let shown = get_view_digest(&router, &fx.state, &cookie, &nonce)
                .await
                .expect("an approvable page carries its digest");

            let swapped = stellar_agent_core::approval::fixtures::trustline_pending(
                "GAQAA5L65LSYH7CQ3VTJ7F3HHLGCL3DSLAR2Y47263D56MNNGHSQSTVY",
                "USDC",
                "GBBD47IF6LWK7P7MDEVSCWR7DPUWV3NY3DTQEVFL4NAT4AQH3ZLLFLA5",
                None,
                100,
                42,
                "424242".to_owned(),
                DEFAULT_TTL_MS,
            );
            swap_entry(&store_path, &nonce, swapped);
            let current = get_view_digest(&router, &fx.state, &cookie, &nonce)
                .await
                .expect("the swapped-in entry holds a valid digest of its own");
            assert_ne!(current, shown);

            let resp =
                post_challenge(&router, &fx.state, &cookie, &csrf, &nonce, Some(&shown)).await;
            assert_presence_changed(resp).await;
            assert!(fx.state.action_challenges.lock().unwrap().is_empty());
            assert_entry_untouched(&store_path, &nonce);
            assert_eq!(fx.audit_rows("approval_attested_remote"), 0);
        });
    }

    /// A challenge minted over the page's digest, whose entry is replaced
    /// before the signed decision arrives, approves nothing: the decision
    /// compares the digest the signed challenge fixed with the entry it
    /// would attest. A reload shows the current entry, and its approve
    /// attests that entry.
    #[test]
    #[serial]
    fn an_entry_swapped_after_the_challenge_is_not_attested() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let rt = tokio::runtime::Runtime::new().unwrap();
        rt.block_on(async {
            let fx = fixture("swap-after-challenge");
            let store_path = fx.state.ctx.store_path.clone();
            let nonce = insert_payment_entry(&store_path);
            let router = build_router(fx.state.ctx.decision.clone().unwrap());
            let cookie = login(&router, &fx.state, &fx.authenticator).await;
            let csrf = get_csrf(&router, &fx.state, &cookie, &nonce).await;
            let challenge = mint_action_challenge(&router, &fx.state, &cookie, &csrf, &nonce).await;

            let swapped = payment_entry(90_000_000);
            swap_entry(&store_path, &nonce, swapped.clone());
            let assertion = fx.authenticator.sign_valid(&challenge, RP_ID, ORIGIN, 2);
            let resp = post_decision(
                &router,
                &fx.state,
                &cookie,
                &csrf,
                &nonce,
                decision_body("approve", &assertion),
            )
            .await;
            assert_presence_changed(resp).await;
            assert_entry_untouched(&store_path, &nonce);
            assert_eq!(fx.audit_rows("approval_attested_remote"), 0);

            let challenge = mint_action_challenge(&router, &fx.state, &cookie, &csrf, &nonce).await;
            let assertion = fx.authenticator.sign_valid(&challenge, RP_ID, ORIGIN, 3);
            let resp = post_decision(
                &router,
                &fx.state,
                &cookie,
                &csrf,
                &nonce,
                decision_body("approve", &assertion),
            )
            .await;
            assert_eq!(resp.status(), StatusCode::OK);
            assert_eq!(body_json(resp).await["status"], "attested");
            let store = PendingApprovalStore::open(store_path.clone()).unwrap();
            let entry = store.get(&nonce).unwrap();
            assert_eq!(
                entry.kind, swapped.kind,
                "the reloaded page's entry is attested"
            );
            assert!(entry.attestation_blob_b64.is_some());
            drop(store);
            assert_eq!(fx.audit_rows("approval_attested_remote"), 1);
        });
    }

    /// A challenge minted without a view digest, as a reject asks for one,
    /// signs a reject but not an approve.
    #[test]
    #[serial]
    fn a_challenge_without_a_digest_rejects_but_cannot_approve() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let rt = tokio::runtime::Runtime::new().unwrap();
        rt.block_on(async {
            let fx = fixture("digest-less-challenge");
            let store_path = fx.state.ctx.store_path.clone();
            let nonce = insert_payment_entry(&store_path);
            let router = build_router(fx.state.ctx.decision.clone().unwrap());
            let cookie = login(&router, &fx.state, &fx.authenticator).await;
            let csrf = get_csrf(&router, &fx.state, &cookie, &nonce).await;

            let resp = post_challenge(&router, &fx.state, &cookie, &csrf, &nonce, None).await;
            assert_eq!(resp.status(), StatusCode::OK);
            let challenge = challenge_of(&body_json(resp).await);
            let assertion = fx.authenticator.sign_valid(&challenge, RP_ID, ORIGIN, 2);
            let resp = post_decision(
                &router,
                &fx.state,
                &cookie,
                &csrf,
                &nonce,
                decision_body("approve", &assertion),
            )
            .await;
            assert_presence_changed(resp).await;
            assert_entry_untouched(&store_path, &nonce);
            assert_eq!(fx.audit_rows("approval_attested_remote"), 0);

            let resp = post_challenge(&router, &fx.state, &cookie, &csrf, &nonce, None).await;
            let challenge = challenge_of(&body_json(resp).await);
            let assertion = fx.authenticator.sign_valid(&challenge, RP_ID, ORIGIN, 3);
            let resp = post_decision(
                &router,
                &fx.state,
                &cookie,
                &csrf,
                &nonce,
                decision_body("reject", &assertion),
            )
            .await;
            assert_eq!(resp.status(), StatusCode::OK);
            assert_eq!(body_json(resp).await["status"], "rejected");
            assert_eq!(fx.audit_rows("approval_rejected_remote"), 1);
        });
    }

    /// A stored summary destination that fails its checksum is an ordinary
    /// entry: the remote reject challenge finds it and the reject writes the
    /// tombstone. An approve over the shown view answers `inconsistent` from
    /// the attestation check and changes nothing.
    #[test]
    #[serial]
    fn a_refused_destination_is_rejected_remotely_and_never_approved() {
        let guard_home = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        assert!(
            guard_home
                .path()
                .join(stellar_agent_test_support::sandbox::MARKER)
                .is_file(),
            "owned wallet root is marked before the home guard"
        );
        let _guard_home = stellar_agent_test_support::StellarAgentHomeGuard::new(guard_home.path());
        let rt = tokio::runtime::Runtime::new().unwrap();
        rt.block_on(async {
            let fx = fixture("refused-destination");
            let store_path = fx.state.ctx.store_path.clone();
            let nonce = insert_payment_entry(&store_path);
            let good = "GBPXXOA5N4JYPESHAADMQKBPWZWQDQ64ZV6ZL2S3LAGW4SY7NTCMWIVL";
            let line = format!("summary_to = \"{good}\"");
            let text = std::fs::read_to_string(&store_path).unwrap();
            assert_eq!(text.matches(&line).count(), 1);
            let bad = format!("summary_to = \"{}A\"", &good[..55]);
            std::fs::write(&store_path, text.replace(&line, &bad)).unwrap();
            let router = build_router(fx.state.ctx.decision.clone().unwrap());
            let cookie = login(&router, &fx.state, &fx.authenticator).await;
            let csrf = get_csrf(&router, &fx.state, &cookie, &nonce).await;
            let shown = get_view_digest(&router, &fx.state, &cookie, &nonce)
                .await
                .expect("the page shows the envelope terms");

            let resp =
                post_challenge(&router, &fx.state, &cookie, &csrf, &nonce, Some(&shown)).await;
            assert_eq!(resp.status(), StatusCode::OK);
            let challenge = challenge_of(&body_json(resp).await);
            let assertion = fx.authenticator.sign_valid(&challenge, RP_ID, ORIGIN, 2);
            let resp = post_decision(
                &router,
                &fx.state,
                &cookie,
                &csrf,
                &nonce,
                decision_body("approve", &assertion),
            )
            .await;
            assert_eq!(resp.status(), StatusCode::CONFLICT);
            let value = body_json(resp).await;
            assert_eq!(value["status"], "inconsistent");
            assert_eq!(value["error"], "approval.entry_inconsistent");
            assert_entry_untouched(&store_path, &nonce);
            assert_eq!(fx.audit_rows("approval_attested_remote"), 0);

            let resp = post_challenge(&router, &fx.state, &cookie, &csrf, &nonce, None).await;
            assert_eq!(resp.status(), StatusCode::OK);
            let challenge = challenge_of(&body_json(resp).await);
            let assertion = fx.authenticator.sign_valid(&challenge, RP_ID, ORIGIN, 3);
            let resp = post_decision(
                &router,
                &fx.state,
                &cookie,
                &csrf,
                &nonce,
                decision_body("reject", &assertion),
            )
            .await;
            assert_eq!(resp.status(), StatusCode::OK);
            assert_eq!(body_json(resp).await["status"], "rejected");
            let store = PendingApprovalStore::open(store_path.clone()).unwrap();
            assert!(matches!(
                store.get(&nonce).unwrap().kind,
                ApprovalKind::Rejected { .. }
            ));
        });
    }

    fn decision_body(decision: &str, assertion: &crate::wire::AssertionWire) -> Vec<u8> {
        serde_json::to_vec(&serde_json::json!({
            "decision": decision,
            "assertion": {
                "id": assertion.id,
                "response": {
                    "authenticator_data": assertion.response.authenticator_data,
                    "client_data_json": assertion.response.client_data_json,
                    "signature": assertion.response.signature,
                },
            },
        }))
        .unwrap()
    }

    #[test]
    #[serial]
    fn approve_route_reports_binding_mismatch() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let rt = tokio::runtime::Runtime::new().unwrap();
        rt.block_on(async {
            let fx = fixture("binding-mismatch-route");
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
            let nonce = entry.approval_nonce.clone();
            {
                let mut store =
                    PendingApprovalStore::open(fx.state.ctx.store_path.clone()).unwrap();
                store
                    .insert(entry, stellar_agent_core::timefmt::now_unix_ms().unwrap())
                    .unwrap();
            }
            let router = build_router(fx.state.ctx.decision.clone().unwrap());
            let cookie = login(&router, &fx.state, &fx.authenticator).await;
            let csrf = get_csrf(&router, &fx.state, &cookie, &nonce).await;
            let challenge = mint_action_challenge(&router, &fx.state, &cookie, &csrf, &nonce).await;
            let assertion = fx.authenticator.sign_valid(&challenge, RP_ID, ORIGIN, 2);
            let response = router
                .with_state(fx.state.clone())
                .oneshot(
                    Request::builder()
                        .method("POST")
                        .uri(format!("/approval/{nonce}/decision"))
                        .header(header::COOKIE, &cookie)
                        .header(CSRF_HEADER_NAME, &csrf)
                        .header(header::CONTENT_TYPE, "application/json")
                        .body(Body::from(decision_body("approve", &assertion)))
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::OK);
            let body = body_json(response).await;
            assert_eq!(body["status"], "binding_mismatch");
            assert_eq!(
                body["message"],
                "this request belongs to another profile or network"
            );
            let store = PendingApprovalStore::open(fx.state.ctx.store_path.clone()).unwrap();
            assert!(store.get(&nonce).unwrap().attestation_blob_b64.is_none());
        });
    }

    #[test]
    #[serial]
    fn happy_path_approve_mints_attestation() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let rt = tokio::runtime::Runtime::new().unwrap();
        rt.block_on(async {
            let fx = fixture("happy");
            let nonce = insert_payment_entry(&fx.state.ctx.store_path);
            let router = build_router(fx.state.ctx.decision.clone().unwrap());

            let cookie = login(&router, &fx.state, &fx.authenticator).await;
            let csrf = get_csrf(&router, &fx.state, &cookie, &nonce).await;
            let challenge = mint_action_challenge(&router, &fx.state, &cookie, &csrf, &nonce).await;
            let assertion = fx.authenticator.sign_valid(&challenge, RP_ID, ORIGIN, 2);

            let resp = router
                .clone()
                .with_state(fx.state.clone())
                .oneshot(
                    Request::builder()
                        .method("POST")
                        .uri(format!("/approval/{nonce}/decision"))
                        .header(header::COOKIE, &cookie)
                        .header(CSRF_HEADER_NAME, &csrf)
                        .header(header::CONTENT_TYPE, "application/json")
                        .body(Body::from(decision_body("approve", &assertion)))
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(resp.status(), StatusCode::OK);
            let body = body_json(resp).await;
            assert_eq!(body["status"], "attested");
            assert!(body.get("attestation").is_none(), "{body}");

            // Independently recompute the version 4 HMAC attestation from
            // the entry's own stored fields, the fixed test attestation key,
            // and the credential that logged in, and assert it matches
            // exactly what the remote ceremony recorded.
            let store = PendingApprovalStore::open(fx.state.ctx.store_path.clone()).unwrap();
            let entry = store.get(&nonce).unwrap().clone();
            drop(store);
            let envelope_sha256_hex = match &entry.kind {
                stellar_agent_core::approval::ApprovalKind::PaymentSimulated {
                    envelope_sha256_hex,
                    ..
                } => envelope_sha256_hex.clone(),
                _ => panic!("expected PaymentSimulated"),
            };
            let envelope_sha256 =
                stellar_agent_core::approval::decode_sha256_hex(&envelope_sha256_hex).unwrap();
            let approver = stellar_agent_core::approval::AttestedApprover::Remote {
                credential_id_b64url: fx.authenticator.credential_id_b64url().to_owned(),
            };
            assert!(entry.attested_approver.as_ref() == Some(&approver));
            assert_eq!(entry.attestation_version, 4);
            let expected = stellar_agent_core::approval::compute_attestation_v4(
                &[0xABu8; 32],
                &fx.state.ctx.context.binding(),
                &nonce,
                &envelope_sha256,
                &entry.process_uid,
                &entry.attested_lifetime(),
                &approver,
            );
            assert_eq!(
                entry.decoded_attestation_blob(),
                Some(expected),
                "the remote attestation authenticates the approving credential"
            );
            assert_eq!(fx.audit_rows("approval_attested_remote"), 1);
        });
    }

    #[test]
    #[serial]
    fn wysiwys_challenge_for_entry_a_does_not_authorize_entry_b() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let rt = tokio::runtime::Runtime::new().unwrap();
        rt.block_on(async {
            let fx = fixture("wysiwys");
            let nonce_a = insert_payment_entry(&fx.state.ctx.store_path);
            let nonce_b = insert_payment_entry(&fx.state.ctx.store_path);
            let router = build_router(fx.state.ctx.decision.clone().unwrap());

            let cookie = login(&router, &fx.state, &fx.authenticator).await;
            let csrf_a = get_csrf(&router, &fx.state, &cookie, &nonce_a).await;
            let csrf_b = get_csrf(&router, &fx.state, &cookie, &nonce_b).await;

            let challenge_a =
                mint_action_challenge(&router, &fx.state, &cookie, &csrf_a, &nonce_a).await;
            let assertion_for_a = fx.authenticator.sign_valid(&challenge_a, RP_ID, ORIGIN, 2);

            // Attempt to use entry A's assertion (over entry A's challenge) to
            // decide entry B.
            let resp = router
                .clone()
                .with_state(fx.state.clone())
                .oneshot(
                    Request::builder()
                        .method("POST")
                        .uri(format!("/approval/{nonce_b}/decision"))
                        .header(header::COOKIE, &cookie)
                        .header(CSRF_HEADER_NAME, &csrf_b)
                        .header(header::CONTENT_TYPE, "application/json")
                        .body(Body::from(decision_body("approve", &assertion_for_a)))
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(
                resp.status(),
                StatusCode::BAD_REQUEST,
                "a challenge/assertion minted for entry A must never authorize entry B"
            );
            assert_entry_untouched(&fx.state.ctx.store_path, &nonce_b);
        });
    }

    #[test]
    #[serial]
    fn unminted_challenge_is_refused() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let rt = tokio::runtime::Runtime::new().unwrap();
        rt.block_on(async {
            let fx = fixture("unminted");
            let nonce = insert_payment_entry(&fx.state.ctx.store_path);
            let router = build_router(fx.state.ctx.decision.clone().unwrap());

            let cookie = login(&router, &fx.state, &fx.authenticator).await;
            let csrf = get_csrf(&router, &fx.state, &cookie, &nonce).await;
            // Never call the challenge-mint endpoint: sign an arbitrary,
            // never-issued challenge instead.
            let bogus_challenge = [0x77u8; 32];
            let assertion = fx
                .authenticator
                .sign_valid(&bogus_challenge, RP_ID, ORIGIN, 2);

            let resp = router
                .clone()
                .with_state(fx.state.clone())
                .oneshot(
                    Request::builder()
                        .method("POST")
                        .uri(format!("/approval/{nonce}/decision"))
                        .header(header::COOKIE, &cookie)
                        .header(CSRF_HEADER_NAME, &csrf)
                        .header(header::CONTENT_TYPE, "application/json")
                        .body(Body::from(decision_body("approve", &assertion)))
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
            assert_entry_untouched(&fx.state.ctx.store_path, &nonce);
        });
    }

    #[test]
    #[serial]
    fn replayed_challenge_is_refused_second_time() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let rt = tokio::runtime::Runtime::new().unwrap();
        rt.block_on(async {
            let fx = fixture("replay");
            let nonce = insert_payment_entry(&fx.state.ctx.store_path);
            let router = build_router(fx.state.ctx.decision.clone().unwrap());

            let cookie = login(&router, &fx.state, &fx.authenticator).await;
            let csrf = get_csrf(&router, &fx.state, &cookie, &nonce).await;
            let challenge = mint_action_challenge(&router, &fx.state, &cookie, &csrf, &nonce).await;
            let assertion = fx.authenticator.sign_valid(&challenge, RP_ID, ORIGIN, 2);

            let first = router
                .clone()
                .with_state(fx.state.clone())
                .oneshot(
                    Request::builder()
                        .method("POST")
                        .uri(format!("/approval/{nonce}/decision"))
                        .header(header::COOKIE, &cookie)
                        .header(CSRF_HEADER_NAME, &csrf)
                        .header(header::CONTENT_TYPE, "application/json")
                        .body(Body::from(decision_body("approve", &assertion)))
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(first.status(), StatusCode::OK, "first use must succeed");
            let blob_after_first = {
                let store = PendingApprovalStore::open(fx.state.ctx.store_path.clone()).unwrap();
                let blob = store.get(&nonce).unwrap().attestation_blob_b64.clone();
                assert!(blob.is_some(), "the first, legitimate use must attest");
                blob
            };

            let second = router
                .clone()
                .with_state(fx.state.clone())
                .oneshot(
                    Request::builder()
                        .method("POST")
                        .uri(format!("/approval/{nonce}/decision"))
                        .header(header::COOKIE, &cookie)
                        .header(CSRF_HEADER_NAME, &csrf)
                        .header(header::CONTENT_TYPE, "application/json")
                        .body(Body::from(decision_body("approve", &assertion)))
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(
                second.status(),
                StatusCode::BAD_REQUEST,
                "replaying the same (challenge, assertion) pair must be refused"
            );

            let blob_after_second = {
                let store = PendingApprovalStore::open(fx.state.ctx.store_path.clone()).unwrap();
                store.get(&nonce).unwrap().attestation_blob_b64.clone()
            };
            assert_eq!(
                blob_after_first, blob_after_second,
                "a refused replay must not re-attest or alter the recorded attestation"
            );
        });
    }

    #[test]
    #[serial]
    fn wrong_origin_is_refused() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let rt = tokio::runtime::Runtime::new().unwrap();
        rt.block_on(async {
            let fx = fixture("wrong-origin");
            let nonce = insert_payment_entry(&fx.state.ctx.store_path);
            let router = build_router(fx.state.ctx.decision.clone().unwrap());

            let cookie = login(&router, &fx.state, &fx.authenticator).await;
            let csrf = get_csrf(&router, &fx.state, &cookie, &nonce).await;
            let challenge = mint_action_challenge(&router, &fx.state, &cookie, &csrf, &nonce).await;
            // Correct rp_id, but a clientDataJSON origin that does not match
            // the server's expected origin, as if a foreign page relayed a
            // same-RP-ID assertion.
            let assertion = fx
                .authenticator
                .sign_valid(&challenge, RP_ID, "https://attacker.example:8443", 2);

            let resp = router
                .clone()
                .with_state(fx.state.clone())
                .oneshot(
                    Request::builder()
                        .method("POST")
                        .uri(format!("/approval/{nonce}/decision"))
                        .header(header::COOKIE, &cookie)
                        .header(CSRF_HEADER_NAME, &csrf)
                        .header(header::CONTENT_TYPE, "application/json")
                        .body(Body::from(decision_body("approve", &assertion)))
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(
                resp.status(),
                StatusCode::BAD_REQUEST,
                "a clientDataJSON origin that does not match the server's expected origin must be refused"
            );
            assert_entry_untouched(&fx.state.ctx.store_path, &nonce);
        });
    }

    #[test]
    #[serial]
    fn cross_origin_true_is_refused() {
        assert_origin_member_refused("crossOrigin", serde_json::json!(true));
    }

    #[test]
    #[serial]
    fn cross_origin_null_is_refused() {
        assert_origin_member_refused("crossOrigin", serde_json::Value::Null);
    }

    #[test]
    #[serial]
    fn top_origin_string_is_refused() {
        assert_origin_member_refused("topOrigin", serde_json::json!(ORIGIN));
    }

    #[test]
    #[serial]
    fn top_origin_null_is_refused() {
        assert_origin_member_refused("topOrigin", serde_json::Value::Null);
    }

    fn assert_origin_member_refused(name: &str, value: serde_json::Value) {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let rt = tokio::runtime::Runtime::new().unwrap();
        rt.block_on(async {
            let fx = fixture("origin-member");
            let nonce = insert_payment_entry(&fx.state.ctx.store_path);
            let router = build_router(fx.state.ctx.decision.clone().unwrap());
            let cookie = login(&router, &fx.state, &fx.authenticator).await;
            let csrf = get_csrf(&router, &fx.state, &cookie, &nonce).await;
            let challenge = mint_action_challenge(&router, &fx.state, &cookie, &csrf, &nonce).await;
            let assertion = fx.authenticator.sign_assertion(
                &challenge,
                RP_ID,
                ORIGIN,
                crate::test_helpers::FLAG_UP | crate::test_helpers::FLAG_UV,
                2,
                &[(name, value)],
            );
            let resp = post_decision(
                &router,
                &fx.state,
                &cookie,
                &csrf,
                &nonce,
                decision_body("approve", &assertion),
            )
            .await;
            assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
            assert_entry_untouched(&fx.state.ctx.store_path, &nonce);
        });
    }

    #[test]
    #[serial]
    fn origin_port_mismatch_is_refused() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let rt = tokio::runtime::Runtime::new().unwrap();
        rt.block_on(async {
            let fx = fixture("origin-port-mismatch");
            let nonce = insert_payment_entry(&fx.state.ctx.store_path);
            let router = build_router(fx.state.ctx.decision.clone().unwrap());

            let cookie = login(&router, &fx.state, &fx.authenticator).await;
            let csrf = get_csrf(&router, &fx.state, &cookie, &nonce).await;
            let challenge = mint_action_challenge(&router, &fx.state, &cookie, &csrf, &nonce).await;
            // Same host as ORIGIN, but the wrong port.
            let assertion = fx.authenticator.sign_valid(
                &challenge,
                RP_ID,
                "https://wallet.test.internal:9999",
                2,
            );

            let resp = router
                .clone()
                .with_state(fx.state.clone())
                .oneshot(
                    Request::builder()
                        .method("POST")
                        .uri(format!("/approval/{nonce}/decision"))
                        .header(header::COOKIE, &cookie)
                        .header(CSRF_HEADER_NAME, &csrf)
                        .header(header::CONTENT_TYPE, "application/json")
                        .body(Body::from(decision_body("approve", &assertion)))
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(
                resp.status(),
                StatusCode::BAD_REQUEST,
                "an origin with the correct host but wrong port must be refused"
            );
            assert_entry_untouched(&fx.state.ctx.store_path, &nonce);
        });
    }

    #[test]
    #[serial]
    fn expired_session_is_refused_like_no_session() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let rt = tokio::runtime::Runtime::new().unwrap();
        rt.block_on(async {
            let fx = fixture("expired-session");
            let router = build_router(fx.state.ctx.decision.clone().unwrap());

            let cookie = login(&router, &fx.state, &fx.authenticator).await;

            // Overwrite the freshly-minted session with one anchored far
            // enough in the past to already be expired, keeping the same
            // session id / csrf key so the cookie the client holds is still
            // the "right" one; only its age makes it invalid.
            {
                let mut guard = fx.state.session.lock().unwrap();
                let live = guard.as_ref().unwrap().clone();
                let expired_created_at = std::time::Instant::now()
                    - crate::session::SESSION_ABSOLUTE_TTL
                    - std::time::Duration::from_secs(1);
                let mut expired = SessionState::generate_at(
                    live.credential_id_b64url.clone(),
                    expired_created_at,
                );
                expired.session_id = live.session_id.clone();
                expired.csrf_key = live.csrf_key;
                *guard = Some(expired);
            }

            let resp = router
                .clone()
                .with_state(fx.state.clone())
                .oneshot(
                    Request::builder()
                        .method("GET")
                        .uri("/inbox")
                        .header(header::COOKIE, &cookie)
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(
                resp.status(),
                StatusCode::NOT_FOUND,
                "an expired session must be refused exactly like no session at all"
            );

            // The stale session must have been dropped, not merely refused
            // once: a fresh login is required, not a retry of the same
            // request.
            let cleared = fx.state.session.lock().unwrap().is_none();
            assert!(cleared, "an expired session must be cleared from state");
        });
    }

    /// Both remote inbox sinks list settled entries apart from waiting ones, a
    /// listener for one entry lists that one alone, and a store that is held by
    /// another process reads as unavailable, never as empty. A settled row
    /// carries a memo's U+202E only as the visible escape.
    #[tokio::test]
    #[serial]
    async fn inbox_sinks_split_scope_and_never_claim_an_empty_list() {
        use stellar_agent_core::approval::fixtures;
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let mut fx = fixture("inbox-settled");
        let store_path = fx.state.ctx.store_path.clone();
        let payments = fixtures::insert_payment_per_state(&store_path, Some("memo\u{202e}"));
        let [waiting, settled @ ..] = payments.clone();
        let [inconsistent, passkey] = fixtures::insert_unapprovable(&store_path);
        let router = build_router(fx.state.ctx.decision.clone().unwrap());
        let cookie = login(&router, &fx.state, &fx.authenticator).await;
        let get = async |state: &RemoteServeState, uri: &str| {
            let request = Request::builder()
                .uri(uri)
                .header(header::COOKIE, &cookie)
                .body(Body::empty())
                .unwrap();
            let router = router.clone().with_state(state.clone());
            html_body(router.oneshot(request).await.unwrap()).await
        };
        let nonces = |entries: &serde_json::Value| -> Vec<String> {
            entries
                .as_array()
                .unwrap()
                .iter()
                .map(|entry| entry["approval_nonce"].as_str().unwrap().to_owned())
                .collect()
        };

        for revoked in [false, true] {
            *fx.records.revoked.lock().unwrap() = revoked.then(|| payments.clone().into());
            for scope in [None, Some(waiting.clone()), Some(settled[0].clone())] {
                let served = |nonce: &&String| scope.as_ref().is_none_or(|only| only == *nonce);
                fx.state.selected_nonce = scope.as_deref().map(Into::into);
                let island = data_island(&get(&fx.state, "/inbox").await, "pending-data");
                assert_eq!(island["unavailable"], false);
                let body = get(&fx.state, "/pending.json").await;
                assert!(!body.contains('\u{202e}'), "{body}");
                let poll: serde_json::Value = serde_json::from_str(&body).unwrap();
                for data in [&island, &poll] {
                    let expected: Vec<_> = [&waiting, &inconsistent, &passkey]
                        .into_iter()
                        .filter(|nonce| !revoked || *nonce != &waiting)
                        .filter(served)
                        .collect();
                    assert_eq!(
                        nonces(&data["pending"]).iter().collect::<Vec<_>>(),
                        expected
                    );
                    let expected: Vec<_> = revoked
                        .then_some(&waiting)
                        .into_iter()
                        .chain(&settled)
                        .filter(served)
                        .collect();
                    for (entry, &nonce) in data["settled"].as_array().unwrap().iter().zip(&expected)
                    {
                        assert_eq!(
                            entry.get("revoked").and_then(serde_json::Value::as_bool),
                            (revoked && (nonce == &waiting || nonce == &settled[0]))
                                .then_some(true)
                        );
                    }
                    assert_eq!(
                        nonces(&data["settled"]).iter().collect::<Vec<_>>(),
                        expected
                    );
                }
            }
        }

        let _holder = PendingApprovalStore::open(store_path).unwrap();
        let html = get(&fx.state, "/inbox").await;
        assert_eq!(data_island(&html, "pending-data")["unavailable"], true);
        assert!(html.contains(r#"id="empty-state" hidden>"#), "{html}");
        assert!(
            html.contains(">The list cannot be read right now. This page tries again.</p>"),
            "{html}"
        );
    }

    /// Both remote inbox sinks, the `/inbox` data island and the
    /// `/pending.json` poll, carry a memo's U+202E only as the visible escape.
    #[test]
    #[serial]
    fn inbox_sinks_carry_a_bidi_memo_escaped() {
        use stellar_agent_core::approval::fixtures::INBOX_REFERENCE;
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let rt = tokio::runtime::Runtime::new().unwrap();
        rt.block_on(async {
            let fx = fixture("inbox-bidi");
            // The envelope carries the memo; the stored summary memo, which
            // no surface displays, is absent.
            let envelope = stellar_agent_core::approval::fixtures::payment_envelope(
                "GAQAA5L65LSYH7CQ3VTJ7F3HHLGCL3DSLAR2Y47263D56MNNGHSQSTVY",
                "GBPXXOA5N4JYPESHAADMQKBPWZWQDQ64ZV6ZL2S3LAGW4SY7NTCMWIVL",
                "XLM",
                2_500_000,
                Some("memo\u{202e}"),
                100,
                1_234_567,
            );
            let entry = PendingApproval::new_payment_pending(
                envelope.clone(),
                envelope.as_bytes(),
                "GBPXXOA5N4JYPESHAADMQKBPWZWQDQ64ZV6ZL2S3LAGW4SY7NTCMWIVL".to_owned(),
                2_500_000,
                "XLM".to_owned(),
                None,
                100,
                1_234_567,
                "424242".to_owned(),
                DEFAULT_TTL_MS,
            )
            .unwrap();
            PendingApprovalStore::open(fx.state.ctx.store_path.clone())
                .unwrap()
                .insert(entry, stellar_agent_core::timefmt::now_unix_ms().unwrap())
                .unwrap();
            let router = build_router(fx.state.ctx.decision.clone().unwrap());
            let cookie = login(&router, &fx.state, &fx.authenticator).await;
            let get = |uri: &'static str| {
                router.clone().with_state(fx.state.clone()).oneshot(
                    Request::builder()
                        .method("GET")
                        .uri(uri)
                        .header(header::COOKIE, &cookie)
                        .body(Body::empty())
                        .unwrap(),
                )
            };

            let resp = get("/inbox").await.unwrap();
            assert_eq!(resp.status(), StatusCode::OK);
            let bytes = to_bytes(resp.into_body(), 256 * 1024).await.unwrap();
            let html = std::str::from_utf8(&bytes).unwrap();
            let island = data_island(html, "pending-data");
            assert!(!html.contains(INBOX_REFERENCE));
            assert!(html.contains(r#""value":"memo\\u{202e}""#), "{html}");
            assert!(!html.contains('\u{202e}'), "{html}");

            let resp = get("/pending.json").await.unwrap();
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
        });
    }

    #[test]
    #[serial]
    fn wrong_rp_id_is_refused() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let rt = tokio::runtime::Runtime::new().unwrap();
        rt.block_on(async {
            let fx = fixture("wrong-rp-id");
            let nonce = insert_payment_entry(&fx.state.ctx.store_path);
            let router = build_router(fx.state.ctx.decision.clone().unwrap());

            let cookie = login(&router, &fx.state, &fx.authenticator).await;
            let csrf = get_csrf(&router, &fx.state, &cookie, &nonce).await;
            let challenge = mint_action_challenge(&router, &fx.state, &cookie, &csrf, &nonce).await;
            // Sign with a DIFFERENT rp_id than the server expects.
            let assertion = fx
                .authenticator
                .sign_valid(&challenge, "attacker.example", ORIGIN, 2);

            let resp = router
                .clone()
                .with_state(fx.state.clone())
                .oneshot(
                    Request::builder()
                        .method("POST")
                        .uri(format!("/approval/{nonce}/decision"))
                        .header(header::COOKIE, &cookie)
                        .header(CSRF_HEADER_NAME, &csrf)
                        .header(header::CONTENT_TYPE, "application/json")
                        .body(Body::from(decision_body("approve", &assertion)))
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
            assert_entry_untouched(&fx.state.ctx.store_path, &nonce);
        });
    }

    #[test]
    #[serial]
    fn uv_absent_is_refused() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let rt = tokio::runtime::Runtime::new().unwrap();
        rt.block_on(async {
            let fx = fixture("uv-absent");
            let nonce = insert_payment_entry(&fx.state.ctx.store_path);
            let router = build_router(fx.state.ctx.decision.clone().unwrap());

            let cookie = login(&router, &fx.state, &fx.authenticator).await;
            let csrf = get_csrf(&router, &fx.state, &cookie, &nonce).await;
            let challenge = mint_action_challenge(&router, &fx.state, &cookie, &csrf, &nonce).await;
            // UP set, UV NOT set.
            let assertion = fx.authenticator.sign_assertion(
                &challenge,
                RP_ID,
                ORIGIN,
                crate::test_helpers::FLAG_UP,
                2,
                &[],
            );

            let resp = router
                .clone()
                .with_state(fx.state.clone())
                .oneshot(
                    Request::builder()
                        .method("POST")
                        .uri(format!("/approval/{nonce}/decision"))
                        .header(header::COOKIE, &cookie)
                        .header(CSRF_HEADER_NAME, &csrf)
                        .header(header::CONTENT_TYPE, "application/json")
                        .body(Body::from(decision_body("approve", &assertion)))
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
            assert_entry_untouched(&fx.state.ctx.store_path, &nonce);
        });
    }

    #[test]
    #[serial]
    fn credential_not_allowlisted_is_refused_at_login() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let rt = tokio::runtime::Runtime::new().unwrap();
        rt.block_on(async {
            let fx = fixture("not-allowlisted");
            let router = build_router(fx.state.ctx.decision.clone().unwrap());

            // A DIFFERENT authenticator/credential, never allowlisted (and
            // never enrolled).
            let stranger =
                SoftwareAuthenticator::new([0x99u8; 32], URL_SAFE_NO_PAD.encode([0x55u8; 16]));

            let resp = router
                .clone()
                .with_state(fx.state.clone())
                .oneshot(
                    Request::builder()
                        .method("POST")
                        .uri("/login/challenge")
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            let body = body_json(resp).await;
            let challenge: [u8; 32] = URL_SAFE_NO_PAD
                .decode(body["challenge"].as_str().unwrap())
                .unwrap()
                .try_into()
                .unwrap();
            let assertion = stranger.sign_valid(&challenge, RP_ID, ORIGIN, 1);

            let resp = router
                .clone()
                .with_state(fx.state.clone())
                .oneshot(
                    Request::builder()
                        .method("POST")
                        .uri("/login/assertion")
                        .header(header::CONTENT_TYPE, "application/json")
                        .body(Body::from(decision_body_login(&assertion)))
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(
                resp.status(),
                StatusCode::BAD_REQUEST,
                "a credential absent from allowed_credentials must be refused at login"
            );
        });
    }

    /// Attempts a fresh, valid login with `auth` and returns the response.
    async fn try_login_response(
        router: &Router<RemoteServeState>,
        state: &RemoteServeState,
        auth: &SoftwareAuthenticator,
        sign_count: u32,
    ) -> Response {
        let resp = router
            .clone()
            .with_state(state.clone())
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/login/challenge")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let body = body_json(resp).await;
        let challenge: [u8; 32] = URL_SAFE_NO_PAD
            .decode(body["challenge"].as_str().unwrap())
            .unwrap()
            .try_into()
            .unwrap();
        let assertion = auth.sign_valid(&challenge, RP_ID, ORIGIN, sign_count);
        router
            .clone()
            .with_state(state.clone())
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/login/assertion")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(decision_body_login(&assertion)))
                    .unwrap(),
            )
            .await
            .unwrap()
    }

    /// Attempts a fresh login and checks the invalid-assertion body on refusal.
    async fn try_login(
        router: &Router<RemoteServeState>,
        state: &RemoteServeState,
        auth: &SoftwareAuthenticator,
        sign_count: u32,
    ) -> StatusCode {
        let resp = try_login_response(router, state, auth, sign_count).await;
        let status = resp.status();
        if status != StatusCode::OK {
            assert_eq!(
                body_json(resp).await,
                serde_json::json!({"error": "webauthn_assertion_invalid"})
            );
        }
        status
    }

    #[tokio::test]
    #[serial]
    async fn testnet_login_lock_timeout_is_busy_and_retryable() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let fx = fixture("login-lock-timeout");
        let router = build_router(fx.state.ctx.decision.clone().unwrap());
        let cookie = login(&router, &fx.state, &fx.authenticator).await;
        let before = counter_bytes(&fx.state);
        let mut holder = Holder::new(&fx.state);
        let started = std::time::Instant::now();
        let response = try_login_response(&router, &fx.state, &fx.authenticator, 7).await;
        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert!(started.elapsed() >= Duration::from_secs(2));
        assert!(!response.headers().contains_key(header::SET_COOKIE));
        assert_eq!(body_json(response).await, busy_body());
        assert_eq!(counter_bytes(&fx.state), before);
        assert!(
            cookie.ends_with(
                &fx.state
                    .session
                    .lock()
                    .unwrap()
                    .as_ref()
                    .unwrap()
                    .session_id
                    .to_hex()
            )
        );
        holder.release();
        assert_eq!(
            try_login(&router, &fx.state, &fx.authenticator, 7).await,
            StatusCode::OK
        );
        assert_counter(&fx.state, 7);
    }

    #[tokio::test]
    #[serial]
    async fn testnet_decision_lock_timeout_is_busy_and_retryable() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let fx = fixture("decision-lock-timeout");
        let nonce = insert_payment_entry(&fx.state.ctx.store_path);
        let router = build_router(fx.state.ctx.decision.clone().unwrap());
        let cookie = login(&router, &fx.state, &fx.authenticator).await;
        let csrf = get_csrf(&router, &fx.state, &cookie, &nonce).await;
        let challenge = mint_action_challenge(&router, &fx.state, &cookie, &csrf, &nonce).await;
        let assertion = fx.authenticator.sign_valid(&challenge, RP_ID, ORIGIN, 2);
        let before = counter_bytes(&fx.state);
        let entries = std::fs::read(&fx.state.ctx.store_path).unwrap();
        let audit = std::fs::read(fx.dir.path().join("audit.log")).unwrap();
        let mut holder = Holder::new(&fx.state);
        let started = std::time::Instant::now();
        let response = post_decision(
            &router,
            &fx.state,
            &cookie,
            &csrf,
            &nonce,
            decision_body("approve", &assertion),
        )
        .await;
        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert!(started.elapsed() >= Duration::from_secs(2));
        assert_eq!(body_json(response).await, busy_body());
        assert_eq!(counter_bytes(&fx.state), before);
        assert_eq!(std::fs::read(&fx.state.ctx.store_path).unwrap(), entries);
        assert_eq!(
            std::fs::read(fx.dir.path().join("audit.log")).unwrap(),
            audit
        );
        assert_entry_untouched(&fx.state.ctx.store_path, &nonce);
        assert!(
            cookie.ends_with(
                &fx.state
                    .session
                    .lock()
                    .unwrap()
                    .as_ref()
                    .unwrap()
                    .session_id
                    .to_hex()
            )
        );
        holder.release();
        let challenge = mint_action_challenge(&router, &fx.state, &cookie, &csrf, &nonce).await;
        let assertion = fx.authenticator.sign_valid(&challenge, RP_ID, ORIGIN, 2);
        let response = post_decision(
            &router,
            &fx.state,
            &cookie,
            &csrf,
            &nonce,
            decision_body("approve", &assertion),
        )
        .await;
        assert_eq!(response.status(), StatusCode::OK);
        assert_counter(&fx.state, 2);
        let store = PendingApprovalStore::open(fx.state.ctx.store_path.clone()).unwrap();
        assert!(store.get(&nonce).unwrap().attestation_blob_b64.is_some());
    }

    /// Editing only the profile's allowlist, with the listener state and the
    /// enrollment untouched, refuses the next valid login of the removed
    /// credential; restoring the entry admits it again.
    #[test]
    #[serial]
    fn revoked_credential_cannot_login_without_restart() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let rt = tokio::runtime::Runtime::new().unwrap();
        rt.block_on(async {
            let fx = fixture("revoked-login");
            let router = build_router(fx.state.ctx.decision.clone().unwrap());
            let id = fx.authenticator.credential_id_b64url().to_owned();
            assert_eq!(
                try_login(&router, &fx.state, &fx.authenticator, 1).await,
                StatusCode::OK
            );

            fx.allow(&[]);
            assert_eq!(
                try_login(&router, &fx.state, &fx.authenticator, 2).await,
                StatusCode::BAD_REQUEST
            );
            assert!(
                fx.state
                    .operator_credentials
                    .find_by_credential_id(&id)
                    .unwrap()
                    .is_some(),
                "the enrollment is untouched"
            );

            fx.allow(std::slice::from_ref(&id));
            assert_eq!(
                try_login(&router, &fx.state, &fx.authenticator, 3).await,
                StatusCode::OK
            );

            assert!(
                OperatorApprovalCredentialStore::new(
                    fx.state.authority.credentials_path().to_path_buf()
                )
                .remove(&id)
                .unwrap()
            );
            assert_eq!(
                try_login(&router, &fx.state, &fx.authenticator, 4).await,
                StatusCode::BAD_REQUEST
            );
        });
    }

    /// Re-enrolls the fixture's credential after a test removed it.
    fn reenroll(fx: &Fixture) {
        OperatorApprovalCredentialStore::new(fx.state.authority.credentials_path().to_path_buf())
            .enroll(OperatorApprovalCredential {
                credential_id_b64url: fx.authenticator.credential_id_b64url().to_owned(),
                public_key_sec1_b64: fx.authenticator.pubkey_uncompressed_b64(),
                rp_id: RP_ID.to_owned(),
                label: "test-device".to_owned(),
                registered_at_unix_ms: 1_750_000_000_000,
                sign_count: None,
                source: stellar_agent_core::approval::OperatorCredentialSource::Enrolled,
            })
            .unwrap();
    }

    /// Revokes the fixture's credential the way `revoke` names: by emptying
    /// the profile's allowlist or by removing its enrollment.
    fn revoke_fixture_credential(
        profile_dir: &std::path::Path,
        credentials_path: &std::path::Path,
        id: &str,
        revoke: &str,
    ) {
        if revoke == "allowlist" {
            write_profile(profile_dir, &[]);
        } else {
            assert!(
                OperatorApprovalCredentialStore::new(credentials_path.to_path_buf())
                    .remove(id)
                    .unwrap()
            );
        }
    }

    /// The credential is revoked after the login's first authorization read
    /// and its verification, before the session is created: the verified
    /// login refuses and no session exists. Once authorization is restored,
    /// the next login succeeds.
    #[test]
    #[serial]
    fn revocation_during_login_verification_refuses() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let rt = tokio::runtime::Runtime::new().unwrap();
        rt.block_on(async {
            for revoke in ["allowlist", "enrollment"] {
                let fx = fixture(&format!("login-verify-{revoke}"));
                let router = build_router(fx.state.ctx.decision.clone().unwrap());
                let id = fx.authenticator.credential_id_b64url().to_owned();
                let fired = std::rc::Rc::new(std::cell::Cell::new(false));
                let hook_fired = std::rc::Rc::clone(&fired);
                let profile_dir = fx.profile_dir();
                let credentials_path = fx.state.authority.credentials_path().to_path_buf();
                let revoked_id = id.clone();
                login_hook::install(login_hook::Point::Counted, move || {
                    hook_fired.set(true);
                    revoke_fixture_credential(&profile_dir, &credentials_path, &revoked_id, revoke);
                });
                assert_eq!(
                    try_login(&router, &fx.state, &fx.authenticator, 1).await,
                    StatusCode::BAD_REQUEST,
                    "{revoke}"
                );
                assert!(fired.get(), "{revoke}");
                assert!(fx.state.session.lock().unwrap().is_none(), "{revoke}");

                if revoke == "allowlist" {
                    fx.allow(std::slice::from_ref(&id));
                } else {
                    reenroll(&fx);
                }
                assert_eq!(
                    try_login(&router, &fx.state, &fx.authenticator, 2).await,
                    StatusCode::OK,
                    "{revoke}"
                );
            }
        });
    }

    /// The status of a `GET` of `uri` with the session `cookie`.
    async fn get_status(
        router: &Router<RemoteServeState>,
        state: &RemoteServeState,
        cookie: &str,
        uri: &str,
    ) -> StatusCode {
        router
            .clone()
            .with_state(state.clone())
            .oneshot(
                Request::builder()
                    .uri(uri)
                    .header(header::COOKIE, cookie)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap()
            .status()
    }

    /// A live session whose credential is revoked serves no further GET.
    /// With no decision in between, each authenticated GET route answers
    /// `404` on the next request and drops the session.
    #[test]
    #[serial]
    fn revoked_session_serves_no_authenticated_get() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let rt = tokio::runtime::Runtime::new().unwrap();
        rt.block_on(async {
            for revoke in ["allowlist", "enrollment"] {
                for route in [
                    "/inbox",
                    "/pending.json",
                    "/approval/{nonce}",
                    "/static/app.js",
                    "/static/app-shared.js",
                ] {
                    let tag = route.replace(['/', '{', '}', '.'], "-");
                    let fx = fixture(&format!("revoked-get-{revoke}{tag}"));
                    let nonce = insert_payment_entry(&fx.state.ctx.store_path);
                    let router = build_router(fx.state.ctx.decision.clone().unwrap());
                    let cookie = login(&router, &fx.state, &fx.authenticator).await;
                    let uri = route.replace("{nonce}", &nonce);
                    assert_eq!(
                        get_status(&router, &fx.state, &cookie, &uri).await,
                        StatusCode::OK,
                        "{revoke} {uri}"
                    );

                    revoke_fixture_credential(
                        &fx.profile_dir(),
                        fx.state.authority.credentials_path(),
                        fx.authenticator.credential_id_b64url(),
                        revoke,
                    );
                    assert_eq!(
                        get_status(&router, &fx.state, &cookie, &uri).await,
                        StatusCode::NOT_FOUND,
                        "{revoke} {uri}"
                    );
                    assert!(fx.state.session.lock().unwrap().is_none(), "{revoke} {uri}");
                }
            }
        });
    }

    #[tokio::test]
    #[serial]
    async fn signed_live_scope_and_login_gate() {
        use stellar_agent_core::approval::protected_fixtures::{
            ProtectedConsentFixture, SIGNED_ORIGIN, SIGNED_RP_ID,
        };
        use stellar_agent_core::approval::{
            ApprovalContext, ListenerIdentity, RemoteApprovalAuthority,
        };
        use stellar_agent_core::profile::caip2::Caip2;
        use stellar_agent_test_support::webauthn::TestAuthenticator;
        for chain in [Caip2::Mainnet, Caip2::Testnet] {
            for change in [
                "same pin",
                "pin",
                "rp",
                "chain",
                "context profile",
                "origin",
            ] {
                let sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
                let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(sandbox.path());
                let fx = fixture("signed-live");
                let mut signed = ProtectedConsentFixture::on_chain("signed-live", chain);
                let mut profile = signed.profile().clone();
                profile.remote_approval = Some(
                    serde_json::from_value(json!({
                        "enabled": true, "bind": "127.0.0.1:0", "rp_id": SIGNED_RP_ID,
                        "allowed_credentials": []
                    }))
                    .unwrap(),
                );
                stellar_agent_core::profile::loader::save_to_dir(
                    signed.name(),
                    &profile,
                    &signed.home().join("profiles"),
                )
                .unwrap();
                let signer = TestAuthenticator::from_seed([0x11; 32], vec![0x42; 16]);
                signed.sign_signed_origin_policy(&[&signer], &[7; 32]);
                let current = signed.authority().load_current().unwrap();
                let mut state = fx.state.clone();
                state.listener = Some(crate::SignedListener {
                    identity: ListenerIdentity::capture(current.policy()).unwrap(),
                    authority: signed.authority(),
                });
                state.rp_id = SIGNED_RP_ID.into();
                state.expected_origin = SIGNED_ORIGIN.into();
                state.chain = chain;
                state.authority =
                    Arc::new(RemoteApprovalAuthority::for_profile(signed.name()).unwrap());
                state.operator_credentials = Arc::new(OperatorApprovalCredentialStore::new(
                    state.authority.credentials_path().to_path_buf(),
                ));
                state.ctx = Arc::new(crate::RemoteContext {
                    context: ApprovalContext::from_profile(signed.name(), &profile),
                    store_path: signed.store_path(),
                    presence_authority: Some(signed.authority()),
                    decision: None,
                });
                let router = signed_router();
                let cookie = login(&router, &state, &fx.authenticator).await;
                let counters = std::fs::read(state.authority.credentials_path()).unwrap();
                match change {
                    "same pin" => signed.sign_signed_origin_policy(&[&signer], &[7; 32]),
                    "pin" => signed.sign_signed_origin_policy(&[&signer], &[8; 32]),
                    "rp" => {
                        profile.remote_approval.as_mut().unwrap().rp_id = "foreign.example".into();
                        stellar_agent_core::profile::loader::save_to_dir(
                            signed.name(),
                            &profile,
                            &signed.home().join("profiles"),
                        )
                        .unwrap();
                    }
                    "chain" => {
                        state.chain = if chain.is_mainnet() {
                            Caip2::Testnet
                        } else {
                            Caip2::Mainnet
                        }
                    }
                    "context profile" => {
                        state.ctx = Arc::new(crate::RemoteContext {
                            context: ApprovalContext::from_profile("foreign", &profile),
                            store_path: signed.store_path(),
                            presence_authority: Some(signed.authority()),
                            decision: None,
                        })
                    }
                    "origin" => state.expected_origin = "https://foreign.example".into(),
                    _ => unreachable!(),
                }
                let response = router
                    .clone()
                    .with_state(state.clone())
                    .oneshot(
                        Request::builder()
                            .method("POST")
                            .uri("/login/challenge")
                            .body(Body::empty())
                            .unwrap(),
                    )
                    .await
                    .unwrap();
                let valid = change == "same pin";
                assert_eq!(
                    response.status(),
                    if valid {
                        StatusCode::OK
                    } else {
                        StatusCode::BAD_REQUEST
                    },
                    "{change}"
                );
                assert_eq!(body_json(response).await.get("challenge").is_some(), valid);
                let admission = signed.authority().admit().unwrap();
                assert_eq!(
                    matches!(
                        policy_credential(
                            &state,
                            state.listener.as_ref().unwrap(),
                            fx.authenticator.credential_id_b64url(),
                            Some(&admission)
                        ),
                        PolicyCredential::Listed(_)
                    ),
                    valid,
                    "{change}"
                );
                drop(admission);
                assert_eq!(
                    get_status(&router, &state, &cookie, "/static/app-shared.js").await,
                    if valid {
                        StatusCode::OK
                    } else {
                        StatusCode::NOT_FOUND
                    },
                    "{change}"
                );
                assert_eq!(
                    std::fs::read(state.authority.credentials_path()).unwrap(),
                    counters
                );
            }
        }
    }

    #[tokio::test]
    #[serial]
    async fn ordinary_remote_switch_to_protected_refuses_without_effects() {
        let sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(sandbox.path());
        for action in ["approve", "reject"] {
            let fx = fixture("protection-switch");
            let nonce = insert_payment_entry(&fx.state.ctx.store_path);
            let router = build_router(fx.state.ctx.decision.clone().unwrap());
            let cookie = login(&router, &fx.state, &fx.authenticator).await;
            let csrf = get_csrf(&router, &fx.state, &cookie, &nonce).await;
            let challenge = mint_action_challenge(&router, &fx.state, &cookie, &csrf, &nonce).await;
            let assertion = fx.authenticator.sign_valid(&challenge, RP_ID, ORIGIN, 2);
            let bytes = std::fs::read(fx.state.authority.credentials_path()).unwrap();
            let profile = fx.state.authority.load_current().unwrap().profile().clone();
            let mut value = serde_json::to_value(profile).unwrap();
            value["protections"] = json!("mainnet-equivalent");
            value["version"] = json!(3);
            let profile = serde_json::from_value(value).unwrap();
            stellar_agent_core::profile::loader::save_to_dir(PROFILE, &profile, &fx.profile_dir())
                .unwrap();
            let public_key: [u8; 65] = URL_SAFE_NO_PAD
                .decode(fx.authenticator.pubkey_uncompressed_b64())
                .unwrap()
                .try_into()
                .unwrap();
            let verified =
                verify_wire_assertion(&assertion, &challenge, RP_ID, &public_key, ORIGIN);
            let witness =
                VerifiedPasskeyAssertion::new_verified(nonce.clone(), verified.map(|_| ()))
                    .unwrap();
            let identity = ApproverIdentity::from_verified_passkey_assertion(
                fx.authenticator.credential_id_b64url().to_owned(),
                witness,
            );
            let decision = if action == "approve" {
                Decision::Approve {
                    nonce: nonce.clone(),
                    shown_view_digest: None,
                }
            } else {
                Decision::Reject {
                    nonce: nonce.clone(),
                }
            };
            assert!(matches!(
                apply_decision(
                    fx.state.ctx.decision.as_ref().unwrap(),
                    decision,
                    RequestIdentity::Remote {
                        identity,
                        authority: fx.state.authority.clone(),
                        chain: fx.state.chain,
                        rp_id: RP_ID.to_owned(),
                    },
                ),
                stellar_agent_approval_ui::Outcome::Unauthorized
            ));
            let response = router
                .clone()
                .with_state(fx.state.clone())
                .oneshot(
                    Request::builder()
                        .method("POST")
                        .uri("/login/challenge")
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::BAD_REQUEST);
            assert!(body_json(response).await.get("challenge").is_none());
            let response = router
                .clone()
                .with_state(fx.state.clone())
                .oneshot(
                    Request::builder()
                        .method("POST")
                        .uri(format!("/approval/{nonce}/decision"))
                        .header(header::COOKIE, &cookie)
                        .header(CSRF_HEADER_NAME, &csrf)
                        .header(header::CONTENT_TYPE, "application/json")
                        .body(Body::from(decision_body(action, &assertion)))
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::NOT_FOUND);
            assert_entry_untouched(&fx.state.ctx.store_path, &nonce);
            assert_eq!(fx.audit_rows("approval_attested_remote"), 0);
            assert_eq!(fx.audit_rows("approval_rejected_remote"), 0);
            assert_eq!(
                std::fs::read(fx.state.authority.credentials_path()).unwrap(),
                bytes
            );
            assert!(fx.state.session.lock().unwrap().is_none());
            assert_eq!(
                get_status(&router, &fx.state, &cookie, "/pending.json").await,
                StatusCode::NOT_FOUND
            );
        }
    }

    /// Removing one credential from the list leaves a still-listed one
    /// logging in.
    #[test]
    #[serial]
    fn unaffected_credential_survives_allowlist_edit() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let rt = tokio::runtime::Runtime::new().unwrap();
        rt.block_on(async {
            let fx = fixture("unaffected-login");
            let router = build_router(fx.state.ctx.decision.clone().unwrap());
            let second = fx.enroll_second();
            let first_id = fx.authenticator.credential_id_b64url().to_owned();
            let second_id = second.credential_id_b64url().to_owned();
            fx.allow(&[first_id, second_id.clone()]);
            assert_eq!(
                try_login(&router, &fx.state, &second, 1).await,
                StatusCode::OK
            );
            fx.allow(std::slice::from_ref(&second_id));
            assert_eq!(
                try_login(&router, &fx.state, &fx.authenticator, 1).await,
                StatusCode::BAD_REQUEST
            );
            assert_eq!(
                try_login(&router, &fx.state, &second, 2).await,
                StatusCode::OK
            );
        });
    }

    /// A logged-in session whose credential is removed from the allowlist
    /// after it minted the action challenge cannot approve or reject with a
    /// valid assertion: nothing is attested or rejected, no decision row is
    /// written, and the session stops being served.
    #[test]
    #[serial]
    fn revoked_session_cannot_approve_or_reject() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let rt = tokio::runtime::Runtime::new().unwrap();
        rt.block_on(async {
            for (decision, revoke) in [
                ("approve", "allowlist"),
                ("reject", "allowlist"),
                ("approve", "enrollment"),
            ] {
                let fx = fixture(&format!("revoked-session-{decision}-{revoke}"));
                let nonce = insert_payment_entry(&fx.state.ctx.store_path);
                let router = build_router(fx.state.ctx.decision.clone().unwrap());
                let cookie = login(&router, &fx.state, &fx.authenticator).await;
                let csrf = get_csrf(&router, &fx.state, &cookie, &nonce).await;
                let challenge =
                    mint_action_challenge(&router, &fx.state, &cookie, &csrf, &nonce).await;
                let assertion = fx.authenticator.sign_valid(&challenge, RP_ID, ORIGIN, 2);

                if revoke == "allowlist" {
                    fx.allow(&[]);
                } else {
                    assert!(
                        OperatorApprovalCredentialStore::new(
                            fx.state.authority.credentials_path().to_path_buf()
                        )
                        .remove(fx.authenticator.credential_id_b64url())
                        .unwrap()
                    );
                }

                let resp = router
                    .clone()
                    .with_state(fx.state.clone())
                    .oneshot(
                        Request::builder()
                            .method("POST")
                            .uri(format!("/approval/{nonce}/decision"))
                            .header(header::COOKIE, &cookie)
                            .header(CSRF_HEADER_NAME, &csrf)
                            .header(header::CONTENT_TYPE, "application/json")
                            .body(Body::from(decision_body(decision, &assertion)))
                            .unwrap(),
                    )
                    .await
                    .unwrap();
                assert_eq!(resp.status(), StatusCode::NOT_FOUND, "{decision} {revoke}");
                assert_entry_untouched(&fx.state.ctx.store_path, &nonce);
                assert_eq!(fx.audit_rows("approval_attested_remote"), 0);
                assert_eq!(fx.audit_rows("approval_rejected_remote"), 0);

                let resp = router
                    .clone()
                    .with_state(fx.state.clone())
                    .oneshot(
                        Request::builder()
                            .uri("/pending.json")
                            .header(header::COOKIE, &cookie)
                            .body(Body::empty())
                            .unwrap(),
                    )
                    .await
                    .unwrap();
                assert_eq!(resp.status(), StatusCode::NOT_FOUND);
                assert!(fx.state.session.lock().unwrap().is_none());
            }
        });
    }

    /// The decision seam's own authorization refusal answers like an invalid
    /// assertion.
    #[test]
    fn unauthorized_outcome_answers_as_an_invalid_assertion() {
        let rt = tokio::runtime::Runtime::new().unwrap();
        rt.block_on(async {
            let resp = outcome_to_response(stellar_agent_approval_ui::Outcome::Unauthorized);
            assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
            assert_eq!(
                body_json(resp).await,
                serde_json::json!({"error": "webauthn_assertion_invalid"})
            );
        });
    }

    /// A user mismatch answers 200 with the bare status and no message.
    #[test]
    fn user_mismatch_outcome_answers_the_bare_status() {
        let rt = tokio::runtime::Runtime::new().unwrap();
        rt.block_on(async {
            let resp = outcome_to_response(stellar_agent_approval_ui::Outcome::UserMismatch);
            assert_eq!(resp.status(), StatusCode::OK);
            assert_eq!(html_body(resp).await, r#"{"status":"user_mismatch"}"#);
        });
    }

    fn decision_body_login(assertion: &crate::wire::AssertionWire) -> Vec<u8> {
        serde_json::to_vec(&serde_json::json!({
            "assertion": {
                "id": assertion.id,
                "response": {
                    "authenticator_data": assertion.response.authenticator_data,
                    "client_data_json": assertion.response.client_data_json,
                    "signature": assertion.response.signature,
                },
            },
        }))
        .unwrap()
    }

    #[test]
    #[serial]
    fn sign_counter_regression_is_refused() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let rt = tokio::runtime::Runtime::new().unwrap();
        rt.block_on(async {
            let fx = fixture("counter-regression");
            let nonce = insert_payment_entry(&fx.state.ctx.store_path);
            let router = build_router(fx.state.ctx.decision.clone().unwrap());

            // First login advances the counter to 5.
            let challenge_resp = router
                .clone()
                .with_state(fx.state.clone())
                .oneshot(
                    Request::builder()
                        .method("POST")
                        .uri("/login/challenge")
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            let body = body_json(challenge_resp).await;
            let challenge: [u8; 32] = URL_SAFE_NO_PAD
                .decode(body["challenge"].as_str().unwrap())
                .unwrap()
                .try_into()
                .unwrap();
            let assertion = fx.authenticator.sign_valid(&challenge, RP_ID, ORIGIN, 5);
            let login_resp = router
                .clone()
                .with_state(fx.state.clone())
                .oneshot(
                    Request::builder()
                        .method("POST")
                        .uri("/login/assertion")
                        .header(header::CONTENT_TYPE, "application/json")
                        .body(Body::from(decision_body_login(&assertion)))
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(login_resp.status(), StatusCode::OK);
            let cookie = login_resp
                .headers()
                .get(header::SET_COOKIE)
                .unwrap()
                .to_str()
                .unwrap()
                .split(';')
                .next()
                .unwrap()
                .to_owned();

            let csrf = get_csrf(&router, &fx.state, &cookie, &nonce).await;
            let challenge2 =
                mint_action_challenge(&router, &fx.state, &cookie, &csrf, &nonce).await;
            // Present counter 3, LOWER than the stored counter (5): a
            // cloned-authenticator signal.
            let assertion2 = fx.authenticator.sign_valid(&challenge2, RP_ID, ORIGIN, 3);

            let resp = router
                .clone()
                .with_state(fx.state.clone())
                .oneshot(
                    Request::builder()
                        .method("POST")
                        .uri(format!("/approval/{nonce}/decision"))
                        .header(header::COOKIE, &cookie)
                        .header(CSRF_HEADER_NAME, &csrf)
                        .header(header::CONTENT_TYPE, "application/json")
                        .body(Body::from(decision_body("approve", &assertion2)))
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(
                resp.status(),
                StatusCode::BAD_REQUEST,
                "a non-advancing sign counter must be refused (cloned-authenticator signal)"
            );
            assert_entry_untouched(&fx.state.ctx.store_path, &nonce);
        });
    }

    // ─────────────────────────────────────────────────────────────────────
    // Tests: enrollment helper page
    // ─────────────────────────────────────────────────────────────────────

    /// The signed-origin router mounts neither enrollment helper path,
    /// while the testnet router keeps serving both.
    #[test]
    #[serial]
    fn signed_origin_listener_serves_no_enroll_helper() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let rt = tokio::runtime::Runtime::new().unwrap();
        rt.block_on(async {
            let fx = fixture("enroll-signed-absent");
            for (path, testnet_status) in [
                ("/enroll", StatusCode::OK),
                ("/static/enroll.js", StatusCode::OK),
            ] {
                let request = || {
                    Request::builder()
                        .method("GET")
                        .uri(path)
                        .body(Body::empty())
                        .unwrap()
                };
                let signed = crate::layer_router(signed_router().with_state(fx.state.clone()))
                    .oneshot(request())
                    .await
                    .unwrap();
                assert_eq!(signed.status(), StatusCode::NOT_FOUND, "{path}");
                let testnet = build_router(fx.state.ctx.decision.clone().unwrap())
                    .with_state(fx.state.clone())
                    .oneshot(request())
                    .await
                    .unwrap();
                assert_eq!(testnet.status(), testnet_status, "{path}");
            }
        });
    }

    #[test]
    #[serial]
    fn enroll_page_is_reachable_pre_auth() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let rt = tokio::runtime::Runtime::new().unwrap();
        rt.block_on(async {
            let mut fx = fixture("enroll-reachable");
            fx.state.authority = Arc::new(
                stellar_agent_core::approval::RemoteApprovalAuthority::from_paths(
                    r#"it's "a" <b>"#.to_owned(),
                    fx.profile_dir(),
                    fx.state.operator_credentials.path().to_path_buf(),
                )
                .unwrap(),
            );
            let router = build_router(fx.state.ctx.decision.clone().unwrap());

            let resp = router
                .clone()
                .with_state(fx.state.clone())
                .oneshot(
                    Request::builder()
                        .method("GET")
                        .uri("/enroll")
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(
                resp.status(),
                StatusCode::OK,
                "the enrollment helper page must be reachable with no session"
            );
            let html = html_body(resp).await;
            assert!(html.contains(RP_ID));
            assert!(html.contains(r#"id="enroll-btn""#));
            // `signed-login.test.mjs` runs `enroll.js` on this word.
            assert!(
                html.contains(r#""profile_word":"'it'\"'\"'s \"a\" \u003cb\u003e'""#),
                "{html}"
            );
        });
    }

    #[test]
    #[serial]
    fn enroll_page_shares_login_rate_limiter_and_refuses_once_exhausted() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let rt = tokio::runtime::Runtime::new().unwrap();
        rt.block_on(async {
            let fx = fixture("enroll-rate-limited");
            const CAPACITY: usize = 3;
            // A non-refilling bucket isolates the routes' shared capacity.
            *fx.state.login_rate_limiter.lock().unwrap() = TokenBucket::new(CAPACITY as f64, 0.0);
            let router = build_router(fx.state.ctx.decision.clone().unwrap());

            for attempt in 0..=CAPACITY {
                let resp = router
                    .clone()
                    .with_state(fx.state.clone())
                    .oneshot(
                        Request::builder()
                            .method("POST")
                            .uri("/login/challenge")
                            .body(Body::empty())
                            .unwrap(),
                    )
                    .await
                    .unwrap();
                let expected = if attempt < CAPACITY {
                    StatusCode::OK
                } else {
                    StatusCode::TOO_MANY_REQUESTS
                };
                assert_eq!(resp.status(), expected);
            }

            let resp = router
                .clone()
                .with_state(fx.state.clone())
                .oneshot(
                    Request::builder()
                        .method("GET")
                        .uri("/enroll")
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(
                resp.status(),
                StatusCode::TOO_MANY_REQUESTS,
                "/enroll must be refused once the shared bucket is exhausted"
            );
        });
    }

    /// An empty bucket refuses a login assertion before the body is parsed and
    /// before a file is read, and leaves the challenge unspent.
    #[tokio::test]
    #[serial]
    async fn login_assertion_shares_the_login_rate_limiter() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let fx = fixture("login-rate-limited");
        let router = build_router(fx.state.ctx.decision.clone().unwrap());
        let post = |body: Vec<u8>| {
            router.clone().with_state(fx.state.clone()).oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/login/assertion")
                    .body(Body::from(body))
                    .unwrap(),
            )
        };
        let challenge = fx.state.login_challenges.lock().unwrap().mint().unwrap();
        let body = decision_body_login(&fx.authenticator.sign_valid(&challenge, RP_ID, ORIGIN, 1));
        *fx.state.login_rate_limiter.lock().unwrap() = TokenBucket::new(0.0, 0.0);

        // Without the profile every read refuses, so only the bucket can
        // answer 429.
        std::fs::remove_dir_all(fx.profile_dir()).unwrap();
        for refused in [b"not json".to_vec(), body.clone()] {
            let resp = post(refused).await.unwrap();
            assert_eq!(resp.status(), StatusCode::TOO_MANY_REQUESTS);
            assert_eq!(body_json(resp).await, json!({"error": "rate_limited"}));
        }

        fx.allow(&[fx.authenticator.credential_id_b64url().to_owned()]);
        *fx.state.login_rate_limiter.lock().unwrap() = TokenBucket::default();
        assert_eq!(post(body).await.unwrap().status(), StatusCode::OK);
    }

    #[test]
    #[serial]
    fn enroll_page_interaction_leaves_operator_credential_store_untouched() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let rt = tokio::runtime::Runtime::new().unwrap();
        rt.block_on(async {
            let fx = fixture("enroll-no-side-effect");
            let router = build_router(fx.state.ctx.decision.clone().unwrap());

            let before = fx.state.operator_credentials.list().unwrap();

            for _ in 0..3 {
                let resp = router
                    .clone()
                    .with_state(fx.state.clone())
                    .oneshot(
                        Request::builder()
                            .method("GET")
                            .uri("/enroll")
                            .body(Body::empty())
                            .unwrap(),
                    )
                    .await
                    .unwrap();
                assert_eq!(resp.status(), StatusCode::OK);

                let resp = router
                    .clone()
                    .with_state(fx.state.clone())
                    .oneshot(
                        Request::builder()
                            .method("GET")
                            .uri("/static/enroll.js")
                            .body(Body::empty())
                            .unwrap(),
                    )
                    .await
                    .unwrap();
                assert_eq!(resp.status(), StatusCode::OK);
            }

            let after = fx.state.operator_credentials.list().unwrap();
            assert_eq!(
                before, after,
                "no /enroll interaction may change the enrolled-credential registry; \
                 this surface has no write endpoint"
            );
        });
    }

    #[test]
    #[serial]
    fn enroll_page_has_no_inline_event_handler_attributes() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let rt = tokio::runtime::Runtime::new().unwrap();
        rt.block_on(async {
            let fx = fixture("enroll-no-inline-handlers");
            let router = build_router(fx.state.ctx.decision.clone().unwrap());

            let resp = router
                .clone()
                .with_state(fx.state.clone())
                .oneshot(
                    Request::builder()
                        .method("GET")
                        .uri("/enroll")
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(resp.status(), StatusCode::OK);
            let html = html_body(resp).await;
            assert!(
                !html_has_inline_event_handler_attribute(&html),
                "the enrollment page must wire its button via addEventListener in \
                 /static/enroll.js, never an inline on*= attribute"
            );
        });
    }

    /// Returns `true` if `html` contains a known inline-event-handler
    /// attribute (`onclick=`, `onload=`, etc.). This codebase never uses
    /// one; every ceremony is wired via `addEventListener` in same-origin JS,
    /// which is what keeps the CSP at `script-src 'self'` with no
    /// `'unsafe-inline'` meaningful (an inline handler attribute executes
    /// regardless of `script-src`, so this is a distinct check from
    /// [`html_has_disallowed_inline_script`]).
    fn html_has_inline_event_handler_attribute(html: &str) -> bool {
        const HANDLER_ATTRS: &[&str] = &[
            "onclick=",
            "onload=",
            "onerror=",
            "onsubmit=",
            "onchange=",
            "oninput=",
            "onfocus=",
            "onblur=",
            "onmouseover=",
            "onkeydown=",
            "onkeyup=",
        ];
        let lower = html.to_lowercase();
        HANDLER_ATTRS.iter().any(|attr| lower.contains(attr))
    }

    #[test]
    #[serial]
    fn csp_contract_holds_across_html_routes() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let rt = tokio::runtime::Runtime::new().unwrap();
        rt.block_on(async {
            let fx = fixture("csp-contract");
            let nonce = insert_payment_entry(&fx.state.ctx.store_path);

            // The fully-layered router (`crate::build_router`, not this
            // module's unlayered `build_router`) is the only one that applies
            // `SecurityHeadersLayer`; the CSP contract only holds through
            // that stack, exactly as a real browser experiences it.
            let layered_router =
                crate::build_router(fx.state.clone(), fx.state.ctx.decision.clone().unwrap());

            // Pre-auth: GET / (the login page).
            let resp = layered_router
                .clone()
                .oneshot(
                    Request::builder()
                        .method("GET")
                        .uri("/")
                        .header(header::HOST, HOST)
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_csp_contract(resp).await;

            // Pre-auth: GET /enroll (the enrollment helper page).
            let resp = layered_router
                .clone()
                .oneshot(
                    Request::builder()
                        .method("GET")
                        .uri("/enroll")
                        .header(header::HOST, HOST)
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_csp_contract(resp).await;

            // Establish a real session via the full login ceremony, using the
            // unlayered router the `login` helper expects, then reuse the
            // resulting cookie against the layered router.
            let unlayered = build_router(fx.state.ctx.decision.clone().unwrap());
            let cookie = login(&unlayered, &fx.state, &fx.authenticator).await;

            let resp = layered_router
                .clone()
                .oneshot(
                    Request::builder()
                        .method("GET")
                        .uri("/inbox")
                        .header(header::HOST, HOST)
                        .header(header::COOKIE, &cookie)
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_csp_contract(resp).await;

            let resp = layered_router
                .clone()
                .oneshot(
                    Request::builder()
                        .method("GET")
                        .uri(format!("/approval/{nonce}"))
                        .header(header::HOST, HOST)
                        .header(header::COOKIE, &cookie)
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_csp_contract(resp).await;
        });
    }

    /// Asserts `resp` carries the hardened CSP (`script-src 'self'`, no
    /// `unsafe-inline`/`unsafe-eval` on it) and that its HTML body contains
    /// no `<script>` tag lacking a `src` attribute, UNLESS that tag is a
    /// `type="application/json"` data island (inert to the browser, never
    /// executed as script), the same sanctioned exception `crate::templates`
    /// relies on throughout.
    async fn assert_csp_contract(resp: Response) {
        assert_eq!(resp.status(), StatusCode::OK);
        let csp = resp
            .headers()
            .get(header::CONTENT_SECURITY_POLICY)
            .expect("CSP header must be present on every response")
            .to_str()
            .unwrap()
            .to_owned();
        assert!(csp.contains("script-src 'self'"));
        assert!(!csp.contains("script-src 'self' 'unsafe-inline'"));
        assert!(!csp.contains("unsafe-eval"));

        let html = html_body(resp).await;
        assert!(
            !html_has_disallowed_inline_script(&html),
            "HTML response must contain no executable inline <script>"
        );
    }

    /// Returns `true` if `html` contains a `<script>` tag that is neither
    /// externally sourced (`src=`) nor an inert JSON data island
    /// (`type="application/json"`), i.e. a real, executable inline script,
    /// which the CSP's `script-src 'self'` (no `'unsafe-inline'`) would block
    /// in a real browser and which this codebase must never reintroduce.
    fn html_has_disallowed_inline_script(html: &str) -> bool {
        let mut rest = html;
        while let Some(idx) = rest.find("<script") {
            let after = &rest[idx + "<script".len()..];
            let Some(close) = after.find('>') else {
                return true; // malformed tag: fail closed
            };
            let tag_attrs = &after[..close];
            // Attribute-token matching: `src=` must be its own attribute
            // token, so a hypothetical `data-src=` attribute never counts as
            // externally sourced, and both quote styles of the inert JSON
            // data-island type are recognized.
            let is_data_island = tag_attrs
                .split_whitespace()
                .any(|t| t == r#"type="application/json""# || t == "type='application/json'");
            let has_src = tag_attrs.split_whitespace().any(|t| t.starts_with("src="));
            if !is_data_island && !has_src {
                return true;
            }
            rest = &after[close + 1..];
        }
        false
    }

    #[test]
    #[serial]
    fn authenticated_detail_renders_selected_context_and_envelope_source() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let rt = tokio::runtime::Runtime::new().unwrap();
        rt.block_on(async {
            let mut fx = fixture("context-source");
            let context = &mut Arc::get_mut(&mut fx.state.ctx).unwrap().context;
            context.profile_name = "remote-treasury".to_owned();
            context.chain_id = "stellar:mainnet".to_owned();
            context.endpoint_host = "https://remote-rpc.example".to_owned();
            context.signer_account = Some("GREMOTEENROLLED".to_owned());
            let entry = stellar_agent_core::approval::PendingApproval::new_payment_pending(
                "AAAAAgAAAAABAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQAAAGQAAAAAAAAAAQAAAAAAAAAAAAAAAQAAAAEAAAAAAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgIAAAABAAAAAAMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAAAAAAAAAAAAD0JAAAAAAAAAAAA=".to_owned(), b"AAAAAgAAAAABAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQAAAGQAAAAAAAAAAQAAAAAAAAAAAAAAAQAAAAEAAAAAAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgIAAAABAAAAAAMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAAAAAAAAAAAAD0JAAAAAAAAAAAA=", "GAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAWHF".to_owned(), 1_000_000, "XLM".to_owned(), None, 100, 1, "1000".to_owned(), stellar_agent_core::approval::DEFAULT_TTL_MS,
            ).unwrap();
            let nonce = entry.approval_nonce.clone();
            let mut store = PendingApprovalStore::open(fx.state.ctx.store_path.clone()).unwrap();
            store.insert(entry, stellar_agent_core::timefmt::now_unix_ms().unwrap()).unwrap();
            drop(store);
            let router = build_router(fx.state.ctx.decision.clone().unwrap());
            let cookie = login(&router, &fx.state, &fx.authenticator).await;
            let response = router.with_state(fx.state).oneshot(Request::builder().uri(format!("/approval/{nonce}")).header(header::COOKIE, cookie).body(Body::empty()).unwrap()).await.unwrap();
            assert_eq!(response.status(), StatusCode::OK);
            let html = html_body(response).await;
            for value in ["remote-treasury", "stellar:mainnet", "https://remote-rpc.example", "GREMOTEENROLLED", "GABAEAQCAIBAEAQCAIBAEAQCAIBAEAQCAIBAEAQCAIBAEAQCAIBAEJXA"] {
                assert!(html.contains(value), "missing {value}: {html}");
            }
        });
    }

    /// Mints a challenge over `shown` and posts `decision` with a real
    /// assertion over it, whose counter is `sign_count`.
    async fn decide(
        fx: &Fixture,
        cookie: &str,
        nonce: &str,
        shown: Option<&str>,
        decision: &str,
        sign_count: u32,
    ) -> Response {
        let router = build_router(fx.state.ctx.decision.clone().unwrap());
        let csrf = get_csrf(&router, &fx.state, cookie, nonce).await;
        let resp = post_challenge(&router, &fx.state, cookie, &csrf, nonce, shown).await;
        assert_eq!(resp.status(), StatusCode::OK);
        let challenge = challenge_of(&body_json(resp).await);
        let assertion = fx
            .authenticator
            .sign_valid(&challenge, RP_ID, ORIGIN, sign_count);
        let body = decision_body(decision, &assertion);
        post_decision(&router, &fx.state, cookie, &csrf, nonce, body).await
    }

    fn insert_entry(store_path: &std::path::Path, entry: PendingApproval) -> String {
        let nonce = entry.approval_nonce.clone();
        PendingApprovalStore::open(store_path.to_path_buf())
            .unwrap()
            .insert(entry, stellar_agent_core::timefmt::now_unix_ms().unwrap())
            .unwrap();
        nonce
    }

    /// The status, the headers and the body of the detail page of `nonce`.
    async fn detail_answer(
        fx: &Fixture,
        cookie: &str,
        nonce: &str,
    ) -> (StatusCode, HeaderMap, String) {
        let resp = build_router(fx.state.ctx.decision.clone().unwrap())
            .with_state(fx.state.clone())
            .oneshot(
                Request::builder()
                    .uri(format!("/approval/{nonce}"))
                    .header(header::COOKIE, cookie)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        (resp.status(), resp.headers().clone(), html_body(resp).await)
    }

    /// The detail page beside a held approval store is the busy page, and the
    /// same request shows the entry after the release.
    #[tokio::test]
    #[serial]
    async fn the_testnet_detail_page_is_busy_beside_a_held_store() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let fx = fixture("detail-store-busy");
        let router = build_router(fx.state.ctx.decision.clone().unwrap());
        let cookie = login(&router, &fx.state, &fx.authenticator).await;
        let nonce = insert_payment_entry(&fx.state.ctx.store_path);

        let held = PendingApprovalStore::open(fx.state.ctx.store_path.clone()).unwrap();
        let (status, headers, page) = detail_answer(&fx, &cookie, &nonce).await;
        stellar_agent_approval_ui::presence::test_support::assert_busy_page(
            status,
            &headers,
            &page,
            TRUST_LINE_SELF_HOSTED,
            &nonce,
        );
        drop(held);

        let (status, headers, page) = detail_answer(&fx, &cookie, &nonce).await;
        assert_eq!(status, StatusCode::OK, "{page}");
        assert!(!headers.contains_key(header::REFRESH));
        assert!(page.contains(&nonce), "{page}");
    }

    /// The remote page shows both buttons for an x402 payment and decides it
    /// like every other payment. The attestation passes the check
    /// `stellar_x402_create_payment` makes over the entry's intent.
    #[tokio::test]
    #[serial]
    async fn the_remote_page_approves_and_rejects_an_x402_payment() {
        use stellar_agent_core::approval::fixtures::{sc_contract, x402_pending_on_chain};
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let fx = fixture("x402");
        let store_path = fx.state.ctx.store_path.clone();
        let router = build_router(fx.state.ctx.decision.clone().unwrap());
        let cookie = login(&router, &fx.state, &fx.authenticator).await;
        let entry = |byte| {
            x402_pending_on_chain(
                fx.state.chain,
                sc_contract(4),
                sc_contract(byte),
                DEFAULT_TTL_MS,
            )
        };

        let nonce = insert_entry(&store_path, entry(5));
        let (status, _, page) = detail_answer(&fx, &cookie, &nonce).await;
        assert_eq!(status, StatusCode::OK, "{page}");
        assert!(page.contains(r#"id="approve-btn""#), "{page}");
        assert!(page.contains("Approve payment"), "{page}");
        assert!(page.contains(r#"id="reject-btn""#), "{page}");
        let shown = get_view_digest(&router, &fx.state, &cookie, &nonce).await;
        let resp = decide(&fx, &cookie, &nonce, shown.as_deref(), "approve", 2).await;
        assert_eq!(resp.status(), StatusCode::OK);
        let answer = body_json(resp).await;
        assert_eq!(answer["status"], "attested");
        let stored = PendingApprovalStore::open(store_path.clone())
            .unwrap()
            .get(&nonce)
            .unwrap()
            .clone();
        let blob = stored.decoded_attestation_blob().unwrap();
        let ApprovalKind::X402Payment {
            intent_digest,
            home_domain,
            ..
        } = &stored.kind
        else {
            panic!("x402 entry: {}", stored.kind.kind_name());
        };
        assert!(stellar_agent_core::approval::verify_attestation(
            &seed_attestation_key("stellar-agent-attestation-remote-x402"),
            &fx.state.ctx.context.binding(),
            &nonce,
            &stellar_agent_core::approval::subject::x402_kind_subject(
                intent_digest,
                home_domain.as_deref()
            ),
            &stored.process_uid,
            &stored.attestation_scope().unwrap(),
            &blob
        ));
        assert_eq!(fx.audit_rows("approval_attested_remote"), 1);

        let nonce = insert_entry(&store_path, entry(6));
        let resp = decide(&fx, &cookie, &nonce, None, "reject", 3).await;
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(body_json(resp).await["status"], "rejected");
        assert_eq!(fx.audit_rows("approval_rejected_remote"), 1);
    }

    /// A rule proposal of this process's user on testnet.
    fn rule_entry() -> PendingApproval {
        PendingApproval::new_rule_proposal_pending(
            stellar_strkey::Contract([0; 32]).to_string().to_string(),
            stellar_agent_core::profile::caip2::TESTNET_PASSPHRASE.to_owned(),
            "stellar:testnet".to_owned(),
            stellar_agent_core::approval::fixtures::rule_proposal_snapshot(),
            "fixture summary".to_owned(),
            stellar_agent_core::approval::process_uid_for_attestation().unwrap(),
            DEFAULT_TTL_MS,
        )
        .unwrap()
    }

    /// The attestation of a rule proposal shows in the answer to its approval,
    /// after a reload and in the answer to a repeated approval. Every other
    /// kind shows the next step instead.
    #[tokio::test]
    #[serial]
    async fn the_remote_page_shows_only_the_attestation_of_a_rule_proposal() {
        use stellar_agent_core::approval::{APPROVED_MESSAGE, fixtures};
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let fx = fixture("shown");
        let store_path = fx.state.ctx.store_path.clone();
        let router = build_router(fx.state.ctx.decision.clone().unwrap());
        let cookie = login(&router, &fx.state, &fx.authenticator).await;
        let uid = stellar_agent_core::approval::process_uid_for_attestation().unwrap();
        let mpp = fixtures::mpp_pending_for(PROFILE, &uid);
        let clawback = fixtures::clawback_opt_in_pending(
            "stellar:testnet",
            "GBPXXOA5N4JYPESHAADMQKBPWZWQDQ64ZV6ZL2S3LAGW4SY7NTCMWIVL",
        );
        let mut sign_counts = 2..;
        for (kind, entry) in [
            ("payment", payment_entry(10_000_000)),
            ("mpp", mpp),
            ("clawback", clawback),
            ("rule", rule_entry()),
        ] {
            let nonce = insert_entry(&store_path, entry);
            let shown = get_view_digest(&router, &fx.state, &cookie, &nonce).await;
            let resp = decide(
                &fx,
                &cookie,
                &nonce,
                shown.as_deref(),
                "approve",
                sign_counts.next().unwrap(),
            )
            .await;
            let answer = body_json(resp).await;
            assert_eq!(answer["status"], "attested", "{kind}: {answer}");
            let resp = decide(
                &fx,
                &cookie,
                &nonce,
                shown.as_deref(),
                "approve",
                sign_counts.next().unwrap(),
            )
            .await;
            let again = body_json(resp).await;
            assert_eq!(again["status"], "already_resolved", "{kind}: {again}");
            let recorded = PendingApprovalStore::open(store_path.clone())
                .unwrap()
                .get(&nonce)
                .unwrap()
                .attestation_blob_b64
                .clone();
            let (_, _, page) = detail_answer(&fx, &cookie, &nonce).await;
            if kind == "rule" {
                let recorded = recorded.unwrap();
                for answer in [&answer, &again] {
                    assert_eq!(answer["attestation"], recorded, "{answer}");
                    assert_eq!(answer["message"], "Approved.", "{answer}");
                }
                assert!(page.contains(&recorded), "{page}");
            } else {
                for answer in [&answer, &again] {
                    assert_eq!(answer["message"], APPROVED_MESSAGE, "{kind}: {answer}");
                    assert!(answer.get("attestation").is_none(), "{kind}: {answer}");
                }
                assert!(page.contains(APPROVED_MESSAGE), "{kind}: {page}");
                if let Some(recorded) = recorded {
                    assert!(!page.contains(&recorded), "{kind}: {page}");
                }
            }
        }
    }

    /// The remote page and a repeated approval show neither the next step nor
    /// the attestation of an approval that its own entry contradicts.
    #[tokio::test]
    #[serial]
    async fn an_unusable_approval_shows_no_result_on_the_remote_page() {
        use stellar_agent_core::approval::{APPROVED_MESSAGE, fixtures};
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let fx = fixture("unusable");
        let store_path = fx.state.ctx.store_path.clone();
        let router = build_router(fx.state.ctx.decision.clone().unwrap());
        let cookie = login(&router, &fx.state, &fx.authenticator).await;
        let mut sign_counts = 2..;
        for (case, edit) in fixtures::UNUSABLE_APPROVAL_EDITS {
            let mut entries = vec![payment_entry(10_000_000)];
            if case != "inconsistent" {
                entries.push(rule_entry());
            }
            for entry in entries {
                let nonce = insert_entry(&store_path, entry);
                let shown = get_view_digest(&router, &fx.state, &cookie, &nonce).await;
                let count = sign_counts.next().unwrap();
                let resp = decide(&fx, &cookie, &nonce, shown.as_deref(), "approve", count).await;
                assert_eq!(body_json(resp).await["status"], "attested", "{case}");
                fixtures::edit_inbox_row(&store_path, &nonce, edit);
                let (status, _, page) = detail_answer(&fx, &cookie, &nonce).await;
                assert_eq!(status, StatusCode::OK, "{case}: {page}");
                assert!(!page.contains(r#"class="attested""#), "{case}: {page}");
                assert_eq!(
                    page.contains(stellar_agent_approval_ui::INCONSISTENT_RECORDED_NOTICE),
                    case == "inconsistent",
                    "{case}: {page}"
                );
                assert!(!page.contains("Reject it."), "{case}: {page}");
                if case == "inconsistent" {
                    let undecided = insert_entry(&store_path, payment_entry(10_000_000));
                    fixtures::edit_inbox_row(&store_path, &undecided, edit);
                    let (_, _, page) = detail_answer(&fx, &cookie, &undecided).await;
                    assert!(
                        page.contains(stellar_agent_approval_ui::INCONSISTENT_NOTICE),
                        "{page}"
                    );
                }
                let count = sign_counts.next().unwrap();
                let resp = decide(&fx, &cookie, &nonce, None, "reject", count).await;
                let answer = body_json(resp).await;
                assert_eq!(answer["status"], "already_resolved", "{case}: {answer}");
                assert_ne!(answer["message"], APPROVED_MESSAGE, "{case}: {answer}");
                assert!(answer.get("attestation").is_none(), "{case}: {answer}");
            }
        }
    }

    /// A repeated decision on a rejected and on a used entry names neither a
    /// next step nor an attestation, although the used entry keeps its record.
    #[tokio::test]
    #[serial]
    async fn a_repeated_remote_decision_on_a_closed_entry_shows_no_approval() {
        use stellar_agent_core::approval::ConsumedOutcome;
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let fx = fixture("closed");
        let store_path = fx.state.ctx.store_path.clone();
        let router = build_router(fx.state.ctx.decision.clone().unwrap());
        let cookie = login(&router, &fx.state, &fx.authenticator).await;
        let mut sign_counts = 2..;
        for (first, status) in [("reject", "rejected"), ("approve", "attested")] {
            let nonce = insert_entry(&store_path, payment_entry(10_000_000));
            let shown = get_view_digest(&router, &fx.state, &cookie, &nonce).await;
            let count = sign_counts.next().unwrap();
            let resp = decide(&fx, &cookie, &nonce, shown.as_deref(), first, count).await;
            assert_eq!(body_json(resp).await["status"], status);
            if first == "approve" {
                assert!(
                    PendingApprovalStore::open(store_path.clone())
                        .unwrap()
                        .consume(&nonce, &"ab".repeat(32), ConsumedOutcome::Confirmed)
                        .unwrap()
                );
            }
            for decision in ["approve", "reject"] {
                let shown = get_view_digest(&router, &fx.state, &cookie, &nonce).await;
                let count = sign_counts.next().unwrap();
                let resp = decide(&fx, &cookie, &nonce, shown.as_deref(), decision, count).await;
                assert_eq!(
                    body_json(resp).await,
                    serde_json::json!({
                        "status": "already_resolved",
                        "message": "This request is no longer open.",
                    }),
                    "{status}, then {decision}"
                );
            }
        }
    }

    /// An x402 entry without readable terms shows no Approve button. A refused
    /// approve leaves the approval store unchanged and records no consent. An
    /// invocation that is no transfer is inconsistent; its signed decision
    /// still writes the passkey counter. One that does not decode stops the
    /// store from loading, so no challenge is minted.
    #[tokio::test]
    #[serial]
    async fn the_remote_page_refuses_an_x402_payment_without_terms() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        use stellar_agent_core::approval::fixtures::{x402_undecodable, x402_without_terms};
        let chain = stellar_agent_core::profile::caip2::Caip2::Testnet;
        for (label, entry, page_status, status, error) in [
            (
                "x402-no-transfer",
                x402_without_terms(chain, DEFAULT_TTL_MS),
                StatusCode::OK,
                StatusCode::CONFLICT,
                "approval.entry_inconsistent",
            ),
            (
                "x402-undecodable",
                x402_undecodable(chain, DEFAULT_TTL_MS),
                StatusCode::SERVICE_UNAVAILABLE,
                StatusCode::SERVICE_UNAVAILABLE,
                "store_unavailable",
            ),
        ] {
            let fx = fixture(label);
            let nonce = insert_entry(&fx.state.ctx.store_path, entry);
            let before = std::fs::read(&fx.state.ctx.store_path).unwrap();
            let router = build_router(fx.state.ctx.decision.clone().unwrap());
            let cookie = login(&router, &fx.state, &fx.authenticator).await;
            let (answered, headers, page) = detail_answer(&fx, &cookie, &nonce).await;
            assert_eq!(answered, page_status, "{label}: {page}");
            assert!(!headers.contains_key(header::REFRESH), "{label}");
            let loads = page_status == StatusCode::OK;
            assert!(!page.contains(r#"id="approve-btn""#), "{label}: {page}");
            assert_eq!(
                page.contains(r#"id="reject-btn""#),
                loads,
                "{label}: {page}"
            );
            let resp = if loads {
                let shown = get_view_digest(&router, &fx.state, &cookie, &nonce).await;
                decide(&fx, &cookie, &nonce, shown.as_deref(), "approve", 2).await
            } else {
                let headers = HeaderMap::from_iter([(header::COOKIE, cookie.parse().unwrap())]);
                let session = require_session(&fx.state, &headers).unwrap();
                let csrf = compute_csrf(&session.csrf_key, &nonce);
                post_challenge(&router, &fx.state, &cookie, &csrf, &nonce, None).await
            };
            assert_eq!(resp.status(), status, "{label}");
            let answer = body_json(resp).await;
            assert_eq!(answer["error"], error, "{label}");
            assert!(answer.get("attestation").is_none(), "{label}: {answer}");
            assert!(
                fx.state.action_challenges.lock().unwrap().is_empty(),
                "{label}: no challenge is held"
            );
            assert_eq!(
                std::fs::read(&fx.state.ctx.store_path).unwrap(),
                before,
                "{label}: the store is unchanged"
            );
            assert_eq!(fx.audit_rows("approval_attested_remote"), 0, "{label}");
        }
    }
}
