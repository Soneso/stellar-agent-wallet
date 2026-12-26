//! The registration of a new passkey.

use axum::{
    extract::{Path, State},
    http::{HeaderMap, StatusCode},
    response::{Html, IntoResponse},
};
use base64::{
    Engine as _, engine::general_purpose::STANDARD, engine::general_purpose::URL_SAFE_NO_PAD,
};

use stellar_agent_core::approval::webauthn_registration::{
    CREDENTIAL_ID_MAX_BYTES, MAX_ATTESTATION_OBJECT_BYTES, MAX_CLIENT_DATA_JSON_BYTES,
    RegistrationExpectation, RegistrationResponse, decode_b64url_capped,
    verify_registration_response,
};
use stellar_agent_core::approval::{ApprovalKind, RegistrationInput};

use super::{JsonBody, csrf_invalid, json_error, json_recorded, parse_csrf_header, verify_csrf};
use crate::{BridgeState, templates, wire::RegistrationResponseJSON};

/// Serves the registration page of an entry.
///
/// Refusals:
///
/// - `404` `approval_not_found`: no such entry, it has expired, or it carries
///   no challenge.
/// - `400` `approval_kind_mismatch`: the entry is of another kind. This tells
///   the sender that the nonce exists, which whoever has the URL already knows.
pub(crate) async fn register_get(
    Path(nonce): Path<String>,
    State(state): State<BridgeState>,
) -> impl IntoResponse {
    let guard = state.approval_store.lock().await;

    let entry = match guard.get(&nonce) {
        Some(e) => e,
        None => return json_error(StatusCode::NOT_FOUND, "approval_not_found"),
    };

    let now_ms = current_unix_ms();
    if entry.is_expired(now_ms) {
        tracing::debug!(path = "/register", "approval entry expired");
        return json_error(StatusCode::NOT_FOUND, "approval_not_found");
    }

    let (csrf_bytes, rp_id, user_handle, challenge) = match &entry.kind {
        ApprovalKind::RegisterPasskey {
            csrf_token,
            rp_id,
            user_handle,
            registration_challenge,
            ..
        } => (
            *csrf_token,
            rp_id.clone(),
            *user_handle,
            *registration_challenge,
        ),
        _ => {
            tracing::debug!(path = "/register", "approval kind mismatch");
            return json_error(StatusCode::BAD_REQUEST, "approval_kind_mismatch");
        }
    };

    drop(guard);

    // The POST could not verify a response without a challenge.
    let Some(challenge) = challenge else {
        tracing::debug!(
            path = "/register",
            "registration entry carries no challenge"
        );
        return json_error(StatusCode::NOT_FOUND, "approval_not_found");
    };

    let csrf_hex = hex::encode(csrf_bytes);
    let user_handle_b64 = URL_SAFE_NO_PAD.encode(user_handle);
    let challenge_b64url = URL_SAFE_NO_PAD.encode(challenge);

    let html = templates::render_register_page(
        &nonce,
        &csrf_hex,
        &rp_id,
        &user_handle_b64,
        &challenge_b64url,
        &state.identity,
    );
    Html(html).into_response()
}

/// Verifies a registration response and records the new passkey.
///
/// [`verify_registration_response`] states the checks. The expected origin is
/// `http://localhost:<port>`, so a page opened at `127.0.0.1` cannot register.
///
/// Refusals:
///
/// - `invalid_body`, with the status of the JSON parser.
/// - `403` `csrf_invalid`: the token is absent, malformed or wrong.
/// - `400` `approval_not_found`: no such entry, it has expired, is of another
///   kind, carries no challenge or is already used, or the store could not be
///   written. When only the sync after the replacement of the file failed, the
///   entry holds the passkey all the same.
/// - `400` `webauthn_registration_invalid`: the response does not decode or
///   verify. The answer does not say which check failed.
pub(crate) async fn register_post(
    Path(nonce): Path<String>,
    State(state): State<BridgeState>,
    headers: HeaderMap,
    JsonBody(payload): JsonBody<RegistrationResponseJSON>,
) -> impl IntoResponse {
    let Some(submitted_csrf) = parse_csrf_header(&headers) else {
        return csrf_invalid();
    };

    let (expected_csrf_bytes, registration_challenge, rp_id) = {
        let guard = state.approval_store.lock().await;
        let entry = match guard.get(&nonce) {
            Some(e) => e,
            None => return json_error(StatusCode::BAD_REQUEST, "approval_not_found"),
        };
        let now_ms = current_unix_ms();
        if entry.is_expired(now_ms) {
            return json_error(StatusCode::BAD_REQUEST, "approval_not_found");
        }
        match &entry.kind {
            ApprovalKind::RegisterPasskey {
                csrf_token,
                registration_challenge,
                rp_id,
                ..
            } => (*csrf_token, *registration_challenge, rp_id.clone()),
            _ => return json_error(StatusCode::BAD_REQUEST, "approval_not_found"),
        }
    };

    if !verify_csrf(&submitted_csrf, expected_csrf_bytes) {
        return csrf_invalid();
    }

    let Some(registration_challenge) = registration_challenge else {
        return json_error(StatusCode::BAD_REQUEST, "approval_not_found");
    };

    let Some(registration_input) = verified_registration_input(
        &payload,
        &registration_challenge,
        &state.expected_origin,
        &rp_id,
    ) else {
        return json_error(StatusCode::BAD_REQUEST, "webauthn_registration_invalid");
    };

    // The lock was released during verification, so the store checks the entry
    // again.
    let result = {
        let mut guard = state.approval_store.lock().await;
        guard.record_passkey_registration(&nonce, registration_input)
    };

    match result {
        Ok(()) => json_recorded(),
        Err(_) => json_error(StatusCode::BAD_REQUEST, "approval_not_found"),
    }
}

/// Verifies `payload` and returns what the store records. The posted ID and key are
/// used only when they equal those in the authenticator data.
fn verified_registration_input(
    payload: &RegistrationResponseJSON,
    challenge: &[u8; 32],
    origin: &str,
    rp_id: &str,
) -> Option<RegistrationInput> {
    if payload.raw_id != payload.id {
        return None;
    }
    let credential_id = decode_b64url_capped(&payload.id, CREDENTIAL_ID_MAX_BYTES)?;
    let public_key_sec1 = STANDARD
        .decode(&payload.response.public_key_sec1_b64)
        .ok()?;
    let client_data_json = decode_b64url_capped(
        &payload.response.client_data_json,
        MAX_CLIENT_DATA_JSON_BYTES,
    )?;
    let attestation_object = decode_b64url_capped(
        &payload.response.attestation_object,
        MAX_ATTESTATION_OBJECT_BYTES,
    )?;

    let verified = verify_registration_response(
        &RegistrationResponse {
            credential_id: &credential_id,
            public_key_sec1: &public_key_sec1,
            client_data_json: &client_data_json,
            attestation_object: &attestation_object,
        },
        &RegistrationExpectation {
            challenge,
            origin,
            rp_id,
        },
    )
    .ok()?;

    RegistrationInput::new(
        verified.credential_id().to_vec(),
        verified.public_key_sec1().to_vec(),
        Some(STANDARD.encode(&attestation_object)),
        payload.response.transports.clone(),
    )
    .ok()
}

/// The Unix time in milliseconds. A clock before 1970 gives `u64::MAX`, so each
/// entry counts as expired.
pub(super) fn current_unix_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(u64::MAX)
}
