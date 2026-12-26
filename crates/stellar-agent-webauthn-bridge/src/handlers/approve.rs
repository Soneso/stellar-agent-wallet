//! The approval of a pending transaction with a passkey.

use axum::{
    extract::{Path, State},
    http::{HeaderMap, StatusCode},
    response::{Html, IntoResponse},
};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use sha2::{Digest, Sha256};

use stellar_agent_core::approval::webauthn::{
    normalize_der_to_compact_low_s, pre_verify_assertion,
};
use stellar_agent_core::approval::{ApprovalKind, AssertionInput};

use super::register::current_unix_ms;
use super::{JsonBody, csrf_invalid, json_error, json_recorded, parse_csrf_header, verify_csrf};
use crate::{BridgeState, templates, wire::AuthenticationResponseJSON};

// The only reasons a failed key lookup logs, at `debug`. `malformed` also covers
// a registry that could not be read.
const LOOKUP_REASON_NOT_FOUND: &str = "not_found";
const LOOKUP_REASON_MALFORMED: &str = "malformed";

/// Serves the approval page of an entry.
///
/// Refusals:
///
/// - `404` `approval_not_found`: no such entry, or it has expired.
/// - `400` `approval_kind_mismatch`: the entry is of another kind. This tells
///   the sender that the nonce exists, which whoever has the URL already knows.
pub(crate) async fn approve_get(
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
        tracing::debug!(path = "/approve", "approval entry expired");
        return json_error(StatusCode::NOT_FOUND, "approval_not_found");
    }

    let (csrf_bytes, auth_digest, credential_id_bytes, entry_rp_id) = match &entry.kind {
        ApprovalKind::SignWithPasskey {
            csrf_token,
            auth_digest,
            credential_id,
            rp_id,
            ..
        } => (
            *csrf_token,
            *auth_digest,
            credential_id.clone(),
            rp_id.clone(),
        ),
        _ => {
            tracing::debug!(path = "/approve", "approval kind mismatch");
            return json_error(StatusCode::BAD_REQUEST, "approval_kind_mismatch");
        }
    };

    drop(guard);

    let csrf_hex = hex::encode(csrf_bytes);
    let auth_digest_hex = hex::encode(auth_digest);
    let credential_id_b64 = URL_SAFE_NO_PAD.encode(&credential_id_bytes);

    let rp_id = entry_rp_id.as_str();

    let html = templates::render_approve_page(
        &nonce,
        &csrf_hex,
        &auth_digest_hex,
        &credential_id_b64,
        rp_id,
        &state.identity,
    );
    Html(html).into_response()
}

/// Verifies an assertion and records it for the wallet to sign with.
///
/// [`pre_verify_assertion`] states the checks. It does not compare the origin in
/// `clientDataJSON`; the relying party ID binds the assertion to the domain.
///
/// Refusals:
///
/// - `invalid_body`, with the status of the JSON parser.
/// - `403` `csrf_invalid`: the token is absent, malformed or wrong.
/// - `400` `approval_not_found`: no such entry, it has expired, is of another
///   kind or is already used, or the store could not be written. When only
///   the sync after the replacement of the file failed, the entry holds the
///   assertion all the same.
/// - `400` `webauthn_assertion_invalid`: the assertion does not decode or
///   verify, or the passkey has no registered key. The answer does not say
///   which, so it does not reveal whether a passkey is registered.
pub(crate) async fn approve_assertion_post(
    Path(nonce): Path<String>,
    State(state): State<BridgeState>,
    headers: HeaderMap,
    JsonBody(payload): JsonBody<AuthenticationResponseJSON>,
) -> impl IntoResponse {
    let Some(submitted_csrf) = parse_csrf_header(&headers) else {
        return csrf_invalid();
    };

    let (expected_csrf_bytes, expected_auth_digest, expected_credential_id, entry_rp_id) = {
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
            ApprovalKind::SignWithPasskey {
                csrf_token,
                auth_digest,
                credential_id,
                rp_id,
                ..
            } => (
                *csrf_token,
                *auth_digest,
                credential_id.clone(),
                rp_id.clone(),
            ),
            _ => return json_error(StatusCode::BAD_REQUEST, "approval_not_found"),
        }
    };

    if !verify_csrf(&submitted_csrf, expected_csrf_bytes) {
        return csrf_invalid();
    }

    let authenticator_data = match URL_SAFE_NO_PAD.decode(&payload.response.authenticator_data) {
        Ok(b) => b,
        Err(_) => return json_error(StatusCode::BAD_REQUEST, "webauthn_assertion_invalid"),
    };
    let client_data_json = match URL_SAFE_NO_PAD.decode(&payload.response.client_data_json) {
        Ok(b) => b,
        Err(_) => return json_error(StatusCode::BAD_REQUEST, "webauthn_assertion_invalid"),
    };
    let signature_der = match URL_SAFE_NO_PAD.decode(&payload.response.signature) {
        Ok(b) => b,
        Err(_) => return json_error(StatusCode::BAD_REQUEST, "webauthn_assertion_invalid"),
    };
    let credential_id = match URL_SAFE_NO_PAD.decode(&payload.id) {
        Ok(b) => b,
        Err(_) => return json_error(StatusCode::BAD_REQUEST, "webauthn_assertion_invalid"),
    };

    // Soroban refuses a high-S signature, and an authenticator may return one.
    let (normalised_sig, _was_high_s) = match normalize_der_to_compact_low_s(&signature_der) {
        Ok(result) => result,
        Err(_) => return json_error(StatusCode::BAD_REQUEST, "webauthn_assertion_invalid"),
    };

    let expected_pubkey = match state
        .pubkey_lookup
        .public_key_sec1_for_credential_id(&expected_credential_id)
    {
        Ok(Some(pubkey)) => pubkey,
        Ok(None) => {
            tracing::debug!(
                path = "/approve/assertion",
                reason = LOOKUP_REASON_NOT_FOUND,
                "passkey public-key lookup failed"
            );
            return json_error(StatusCode::BAD_REQUEST, "webauthn_assertion_invalid");
        }
        Err(_) => {
            tracing::debug!(
                path = "/approve/assertion",
                reason = LOOKUP_REASON_MALFORMED,
                "passkey public-key lookup failed"
            );
            return json_error(StatusCode::BAD_REQUEST, "webauthn_assertion_invalid");
        }
    };

    let rp_id_hash: [u8; 32] = Sha256::digest(entry_rp_id.as_bytes()).into();
    let sig_compact = normalised_sig.as_bytes();

    if let Err(_pre_verify_err) = pre_verify_assertion(
        &expected_auth_digest,
        &expected_pubkey,
        &authenticator_data,
        &client_data_json,
        sig_compact,
        &rp_id_hash,
    ) {
        tracing::debug!(path = "/approve/assertion", "pre_verify_assertion failed");
        return json_error(StatusCode::BAD_REQUEST, "webauthn_assertion_invalid");
    }

    if credential_id != expected_credential_id {
        tracing::debug!(path = "/approve/assertion", "credential_id mismatch");
        return json_error(StatusCode::BAD_REQUEST, "webauthn_assertion_invalid");
    }

    let assertion_input = match AssertionInput::new(
        credential_id,
        authenticator_data,
        client_data_json,
        normalised_sig.as_bytes().to_vec(),
    ) {
        Ok(assertion_input) => assertion_input,
        Err(_err) => {
            tracing::debug!(
                path = "/approve/assertion",
                "assertion input signature invariant failed"
            );
            return json_error(StatusCode::BAD_REQUEST, "webauthn_assertion_invalid");
        }
    };

    let result = {
        let mut guard = state.approval_store.lock().await;
        guard.record_passkey_assertion(&nonce, assertion_input)
    };

    match result {
        Ok(()) => json_recorded(),
        Err(_) => json_error(StatusCode::BAD_REQUEST, "approval_not_found"),
    }
}

/// Removes a passkey entry, whether it registers or approves.
///
/// The token is required so that nobody else can cancel an approval. It answers
/// `403` when the token is absent, malformed or, for a passkey entry, wrong.
///
/// Otherwise it answers `204`. An unknown nonce and an entry of another kind get
/// the same `204`, so the answer does not reveal such an entry; that entry stays
/// in the store.
///
/// A failed removal also gets `204`. The entry then stays, unless only the sync
/// after the replacement of the file failed.
pub(crate) async fn approve_cancel_post(
    Path(nonce): Path<String>,
    State(state): State<BridgeState>,
    headers: HeaderMap,
) -> impl IntoResponse {
    let Some(submitted_csrf) = parse_csrf_header(&headers) else {
        return csrf_invalid();
    };

    // One lock covers the token check and the removal, so the entry checked is the
    // entry removed.
    let mut guard = state.approval_store.lock().await;

    let entry = match guard.get(&nonce) {
        Some(e) => e,
        None => {
            return StatusCode::NO_CONTENT.into_response();
        }
    };

    // Another command owns entries of the other kinds, so they stay.
    let csrf_bytes = match &entry.kind {
        ApprovalKind::SignWithPasskey { csrf_token, .. } => csrf_token,
        ApprovalKind::RegisterPasskey { csrf_token, .. } => csrf_token,
        _ => {
            return StatusCode::NO_CONTENT.into_response();
        }
    };

    if !verify_csrf(&submitted_csrf, *csrf_bytes) {
        return csrf_invalid();
    }

    let _removed = guard.remove(&nonce).unwrap_or(false);
    drop(guard);

    StatusCode::NO_CONTENT.into_response()
}
