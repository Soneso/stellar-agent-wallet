//! Routes and handlers of the enrollment servers.
//!
//! A loopback ceremony serves:
//!
//! | Method | Path | Handler | Auth |
//! |--------|------|---------|------|
//! | `GET`  | `/bootstrap/{token}` | [`bootstrap_get`] | one-time token |
//! | `GET`  | `/static/session-bootstrap.js` | [`session_bootstrap_js_get`] | none |
//! | `GET`  | `/enroll` | [`enroll_page_get`] | session cookie |
//! | `GET`  | `/static/operator-enroll.js` | [`operator_enroll_js_get`] | session cookie |
//! | `POST` | `/enroll/challenge` | [`enroll_challenge_post`] | session + CSRF + proof |
//! | `POST` | `/enroll/credential` | [`enroll_credential_post`] | session + CSRF + proof |
//!
//! A signed-origin ceremony replaces the first two routes, and its `/enroll`
//! shows the code form without a session:
//!
//! | Method | Path | Handler | Auth |
//! |--------|------|---------|------|
//! | `GET`  | `/static/operator-enroll-code.js` | [`operator_enroll_code_js_get`] | none |
//! | `POST` | `/enroll/code` | [`enroll_code_post`] | enrollment code |
//!
//! The POST routes behind the session name the exact error. A registration
//! error comes only after the session proof passed, so it informs only the page
//! that opened the session. The code route tells only whether the code matched,
//! expired or ran out of attempts.

use std::sync::Arc;

use axum::{
    Router,
    body::Bytes,
    extract::{Path, State},
    http::{HeaderMap, HeaderValue, StatusCode, header},
    response::{Html, IntoResponse, Response},
    routing::{get, post},
};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde_json::json;

use stellar_agent_core::approval::webauthn_registration::{
    COSE_ALG_ES256, CREDENTIAL_ID_MAX_BYTES, CREDENTIAL_ID_MIN_BYTES,
    PUBLIC_KEY_UNCOMPRESSED_SEC1_LEN,
};

use crate::auth::{CSRF_HEADER_NAME, compute_csrf, require_session_proof, verify_csrf};
use crate::routes::require_session;
use crate::templates::render_session_bootstrap_page;

use super::confirmation::StagedEnrollment;
use super::enrollment_code::CodeAttempt;
use super::registration::{
    CHALLENGE_BYTES, EnrollCredentialRequest, OperatorRegistrationError, RegistrationChallenge,
    VerifiedOperatorRegistration, normalized_label, verify_operator_registration,
};
use super::templates::{render_code_page, render_enroll_page};
use super::web;
use super::{Ceremony, CodePhase, OperatorEnrollState};

/// The one nonce that the CSRF value of both POST routes behind the session is
/// bound to.
const ENROLL_NONCE: &str = "operator-enroll";

pub(super) fn build_router() -> Router<Arc<OperatorEnrollState>> {
    Router::new()
        .route("/bootstrap/{token}", get(bootstrap_get))
        .route("/enroll", get(enroll_page_get))
        .route("/static/operator-enroll.js", get(operator_enroll_js_get))
        .route(
            "/static/session-bootstrap.js",
            get(session_bootstrap_js_get),
        )
        .route("/enroll/challenge", post(enroll_challenge_post))
        .route("/enroll/credential", post(enroll_credential_post))
}

pub(super) fn build_signed_router() -> Router<Arc<OperatorEnrollState>> {
    Router::new()
        .route("/enroll", get(enroll_page_get))
        .route("/static/operator-enroll.js", get(operator_enroll_js_get))
        .route(
            "/static/operator-enroll-code.js",
            get(operator_enroll_code_js_get),
        )
        .route("/enroll/code", post(enroll_code_post))
        .route("/enroll/challenge", post(enroll_challenge_post))
        .route("/enroll/credential", post(enroll_credential_post))
}

/// A `404` without a body, for a request without a live session or with an
/// unknown or spent bootstrap token.
///
/// One answer for all of them does not tell a prober that a session exists.
fn not_found() -> Response {
    StatusCode::NOT_FOUND.into_response()
}

/// Exchanges the bootstrap token for a session; the answer is the page that
/// stores the session proof.
async fn bootstrap_get(
    State(state): State<Arc<OperatorEnrollState>>,
    Path(token): Path<String>,
) -> Response {
    let mut guard = match state.auth.lock() {
        Ok(g) => g,
        Err(poison) => poison.into_inner(),
    };
    let now = guard.now();
    let Some(session) = guard.exchange_bootstrap(&token, now) else {
        return not_found();
    };
    let cookie = guard.set_cookie_value(&session);
    let purpose = guard.purpose();
    drop(guard);

    let Some(page) = render_session_bootstrap_page(&session.session_proof.to_hex(), purpose) else {
        return not_found();
    };
    let mut resp = Html(page).into_response();
    if let Ok(hv) = HeaderValue::from_str(&cookie) {
        resp.headers_mut().insert(header::SET_COOKIE, hv);
    }
    resp
}

/// Served without a session: the bytes are fixed and carry no secret.
async fn session_bootstrap_js_get() -> Response {
    (
        StatusCode::OK,
        [(
            header::CONTENT_TYPE,
            "application/javascript; charset=utf-8",
        )],
        crate::web::SESSION_BOOTSTRAP_JS,
    )
        .into_response()
}

/// Serves the enrollment page.
///
/// Without a session a signed-origin ceremony serves the code form, and a
/// loopback ceremony answers `404`.
async fn enroll_page_get(
    State(state): State<Arc<OperatorEnrollState>>,
    headers: HeaderMap,
) -> Response {
    let session = match require_session(&state.auth, &headers) {
        Ok(s) => s,
        Err(resp) => {
            if state.signed.is_some() {
                return Html(render_code_page(
                    &state.profile,
                    &state.expected_origin,
                    &state.identity,
                ))
                .into_response();
            }
            return resp;
        }
    };
    let csrf = compute_csrf(&session.csrf_key, ENROLL_NONCE);
    let signed_origin = state
        .signed
        .as_ref()
        .map(|_| state.expected_origin.as_str());
    Html(render_enroll_page(
        &state.profile,
        &csrf,
        state.label_prefill.as_deref(),
        &state.identity,
        state.purpose,
        &state.rp_id,
        signed_origin,
    ))
    .into_response()
}

/// Served without a session: the bytes are fixed and carry no secret.
async fn operator_enroll_code_js_get() -> Response {
    (
        StatusCode::OK,
        [(
            header::CONTENT_TYPE,
            "application/javascript; charset=utf-8",
        )],
        web::OPERATOR_ENROLL_CODE_JS,
    )
        .into_response()
}

/// The type has no `Debug`, so the code cannot reach a log line.
#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct EnrollCodeRequest {
    code: String,
}

/// Exchanges the enrollment code from the terminal for a session.
///
/// A match spends the code and answers the page that stores the session proof. A
/// wrong, spent or malformed code answers `403` `code_invalid`. A malformed body
/// counts as a wrong code, so it uses up an attempt too. The attempt after five
/// wrong codes answers `403` `code_exhausted` and ends the ceremony. An expired
/// code answers `410` `code_expired`.
async fn enroll_code_post(State(state): State<Arc<OperatorEnrollState>>, body: Bytes) -> Response {
    let Some(signed) = state.signed.as_ref() else {
        return not_found();
    };
    let submitted = serde_json::from_slice::<EnrollCodeRequest>(&body)
        .map(|request| request.code)
        .unwrap_or_default();
    let mut auth = match state.auth.lock() {
        Ok(g) => g,
        Err(poison) => poison.into_inner(),
    };
    let now = auth.now();
    let attempt = match signed.code.lock() {
        Ok(mut code) => code.attempt(&submitted, now),
        Err(poison) => poison.into_inner().attempt(&submitted, now),
    };
    match attempt {
        CodeAttempt::Accepted => {}
        CodeAttempt::Refused => {
            return json_response(StatusCode::FORBIDDEN, &json!({"error": "code_invalid"}));
        }
        CodeAttempt::Exhausted => {
            signed.phase.send_replace(CodePhase::Exhausted);
            return json_response(StatusCode::FORBIDDEN, &json!({"error": "code_exhausted"}));
        }
        CodeAttempt::Expired => {
            return json_response(StatusCode::GONE, &json!({"error": "code_expired"}));
        }
    }
    let Some(session) = auth.exchange_bootstrap(&signed.session_token_hex, now) else {
        return internal_error();
    };
    let cookie = auth.set_cookie_value(&session);
    let purpose = auth.purpose();
    drop(auth);
    signed.phase.send_replace(CodePhase::Exchanged);

    let Some(page) = render_session_bootstrap_page(&session.session_proof.to_hex(), purpose) else {
        return internal_error();
    };
    let mut resp = Html(page).into_response();
    if let Ok(hv) = HeaderValue::from_str(&cookie) {
        resp.headers_mut().insert(header::SET_COOKIE, hv);
    }
    resp
}

async fn operator_enroll_js_get(
    State(state): State<Arc<OperatorEnrollState>>,
    headers: HeaderMap,
) -> Response {
    if let Err(resp) = require_session(&state.auth, &headers) {
        return resp;
    }
    (
        StatusCode::OK,
        [(
            header::CONTENT_TYPE,
            "application/javascript; charset=utf-8",
        )],
        web::OPERATOR_ENROLL_JS,
    )
        .into_response()
}

fn csrf_invalid() -> Response {
    json_response(StatusCode::FORBIDDEN, &json!({"error": "csrf_invalid"}))
}

fn bad_request(code: &'static str) -> Response {
    json_response(StatusCode::BAD_REQUEST, &json!({"error": code}))
}

fn conflict(code: &'static str) -> Response {
    json_response(StatusCode::CONFLICT, &json!({"error": code}))
}

fn internal_error() -> Response {
    json_response(
        StatusCode::INTERNAL_SERVER_ERROR,
        &json!({"error": "enroll_failed"}),
    )
}

fn json_response(status: StatusCode, body: &serde_json::Value) -> Response {
    (
        status,
        [(header::CONTENT_TYPE, "application/json")],
        body.to_string(),
    )
        .into_response()
}

/// Locks the ceremony and recovers a poisoned guard.
///
/// Each change under the lock replaces a whole value, so a panic cannot leave one
/// half-written.
fn lock_ceremony(state: &OperatorEnrollState) -> std::sync::MutexGuard<'_, Ceremony> {
    match state.ceremony.lock() {
        Ok(g) => g,
        Err(poison) => poison.into_inner(),
    }
}

/// Authorizes both POST routes behind the session and records the activity.
///
/// It checks the session cookie (`404`), then the CSRF value (`403`
/// `csrf_invalid`), then the session proof (`403` `session_proof_invalid`). It
/// returns the time of the session clock, which the challenge expiry uses.
#[allow(
    clippy::result_large_err,
    reason = "the Err variant is the ready-to-return axum Response for the auth-boundary rejection"
)]
fn authorize_post(
    state: &OperatorEnrollState,
    headers: &HeaderMap,
) -> Result<std::time::Instant, Response> {
    let session = require_session(&state.auth, headers)?;
    let Some(submitted_hex) = headers.get(CSRF_HEADER_NAME).and_then(|v| v.to_str().ok()) else {
        return Err(csrf_invalid());
    };
    if !verify_csrf(&session.csrf_key, ENROLL_NONCE, submitted_hex) {
        return Err(csrf_invalid());
    }
    require_session_proof(&session, headers)?;
    let mut auth = match state.auth.lock() {
        Ok(g) => g,
        Err(poison) => poison.into_inner(),
    };
    let now = auth.now();
    if !auth.record_activity(&session.session_id, now) {
        return Err(not_found());
    }
    Ok(now)
}

/// Returns the registration challenge and the options that the page registers
/// with.
///
/// An unexpired challenge is returned again, so a repeated request does not
/// invalidate the one that the authenticator is signing. After an accepted
/// registration the answer is `409` `already_completed`.
async fn enroll_challenge_post(
    State(state): State<Arc<OperatorEnrollState>>,
    headers: HeaderMap,
    // The page posts `{}`. The body is read so that the connection never closes
    // with unread request bytes.
    _body: Bytes,
) -> Response {
    let now = match authorize_post(&state, &headers) {
        Ok(now) => now,
        Err(resp) => return resp,
    };
    let mut ceremony = lock_ceremony(&state);
    if ceremony.completion.is_none() {
        return conflict("already_completed");
    }
    if ceremony
        .challenge
        .as_ref()
        .is_none_or(|challenge| challenge.is_expired(now))
    {
        ceremony.challenge = Some(RegistrationChallenge::generate(now));
    }
    let Some(challenge) = ceremony.challenge.as_ref() else {
        return internal_error();
    };
    let body = json!({
        "challenge": challenge.to_b64url(),
        "rp_id": state.rp_id,
        "alg": COSE_ALG_ES256,
        "user_verification": "required",
        "resident_key": "required",
        "attestation": "none",
        "timeout_ms": u64::try_from(challenge.remaining(now).as_millis()).unwrap_or(u64::MAX),
    });
    drop(ceremony);
    json_response(StatusCode::OK, &body)
}

fn credential_id_shape_is_valid(b64url: &str) -> bool {
    URL_SAFE_NO_PAD
        .decode(b64url)
        .is_ok_and(|b| (CREDENTIAL_ID_MIN_BYTES..=CREDENTIAL_ID_MAX_BYTES).contains(&b.len()))
}

/// Whether `b64` decodes to a key of the right length with the marker `0x04` of
/// an uncompressed SEC1 key.
fn public_key_shape_is_valid(b64: &str) -> bool {
    URL_SAFE_NO_PAD
        .decode(b64)
        .is_ok_and(|b| b.len() == PUBLIC_KEY_UNCOMPRESSED_SEC1_LEN && b.first() == Some(&0x04))
}

/// Verifies `payload` against the outstanding challenge and returns both.
///
/// # Errors
///
/// - [`OperatorRegistrationError::AlreadyCompleted`]: a registration was accepted
///   before.
/// - [`OperatorRegistrationError::Invalid`]: no challenge is outstanding or the
///   verification failed. The challenge stays, so the page can try again.
/// - [`OperatorRegistrationError::Expired`]: the challenge expired and is
///   dropped, so the next request gets a new one.
fn verify_against_ceremony(
    ceremony: &mut Ceremony,
    payload: &EnrollCredentialRequest,
    expected_origin: &str,
    rp_id: &str,
    now: std::time::Instant,
) -> Result<(VerifiedOperatorRegistration, [u8; CHALLENGE_BYTES]), OperatorRegistrationError> {
    if ceremony.completion.is_none() {
        return Err(OperatorRegistrationError::AlreadyCompleted);
    }
    let challenge = ceremony
        .challenge
        .as_ref()
        .ok_or(OperatorRegistrationError::Invalid)?;
    match verify_operator_registration(payload, challenge, expected_origin, rp_id, now) {
        Ok(verified) => Ok((verified, *challenge.bytes())),
        Err(OperatorRegistrationError::Expired) => {
            ceremony.challenge = None;
            Err(OperatorRegistrationError::Expired)
        }
        Err(error) => Err(error),
    }
}

/// Verifies the registration response and stages the credential for the
/// confirmation at the terminal.
///
/// The checks run in this order:
///
/// 1. [`authorize_post`]. The body is parsed only after it, so an unauthenticated
///    request learns nothing about its body.
/// 2. The fields, with `400` `registration_invalid`, `credential_id_invalid`,
///    `public_key_invalid` or `label_invalid`.
/// 3. The ceremony: `409` `already_completed` after an accepted registration,
///    `400` `registration_invalid` without a challenge.
/// 4. The response: `400` `registration_expired` for an expired challenge, `400`
///    `registration_invalid` for any other failure.
/// 5. For an operator credential, the store: `409` `duplicate_credential_id` for
///    an ID that it holds. This read takes no store lock, so
///    [`super::ConfirmedOperatorEnrollment::persist`] checks again under the lock. A
///    duplicate approval credential is refused by the policy parser.
///
/// None of these refusals changes the ceremony, except that an expired
/// challenge is dropped. A response that passes consumes the challenge and the
/// completion latch under one lock, so of two concurrent valid posts exactly
/// one is staged. The other answers `already_completed`. A post that passes
/// after the terminal stopped waiting consumes both too and gets the same
/// answer.
async fn enroll_credential_post(
    State(state): State<Arc<OperatorEnrollState>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let now = match authorize_post(&state, &headers) {
        Ok(now) => now,
        Err(resp) => return resp,
    };
    let Ok(payload) = serde_json::from_slice::<EnrollCredentialRequest>(&body) else {
        return bad_request("registration_invalid");
    };

    if !credential_id_shape_is_valid(&payload.credential_id_b64url) {
        return bad_request("credential_id_invalid");
    }
    if !public_key_shape_is_valid(&payload.public_key_sec1_b64) {
        return bad_request("public_key_invalid");
    }
    if normalized_label(&payload.label).is_none() {
        return bad_request("label_invalid");
    }

    let mut ceremony = lock_ceremony(&state);
    let (verified, challenge) = match verify_against_ceremony(
        &mut ceremony,
        &payload,
        &state.expected_origin,
        &state.rp_id,
        now,
    ) {
        Ok(verified) => verified,
        Err(OperatorRegistrationError::AlreadyCompleted) => {
            return conflict("already_completed");
        }
        Err(OperatorRegistrationError::Expired) => return bad_request("registration_expired"),
        Err(OperatorRegistrationError::Invalid) => return bad_request("registration_invalid"),
    };
    if let Some(store) = state.store.as_ref() {
        match store.find_by_credential_id(verified.credential_id_b64url()) {
            Ok(None) => {}
            Ok(Some(_)) => return conflict("duplicate_credential_id"),
            Err(error) => {
                tracing::warn!(error = %error, "operator enroll: credential store read failed");
                return internal_error();
            }
        }
    }
    let staged = StagedEnrollment::new(verified, &challenge, state.purpose);
    ceremony.challenge = None;
    let Some(completion) = ceremony.completion.take() else {
        return conflict("already_completed");
    };
    drop(ceremony);
    if completion.send(staged).is_err() {
        // The terminal stopped waiting before this registration arrived.
        return conflict("already_completed");
    }
    json_response(StatusCode::OK, &json!({"status": "awaiting_confirmation"}))
}
