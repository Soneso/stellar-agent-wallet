//! HTTP route handlers for the WebAuthn browser-handoff bridge.
//!
//! This module is a directory with three sub-modules:
//!
//! - [`healthz`]: `GET /healthz` readiness probe.
//! - [`register`]: `GET /register/{nonce}` and `POST /register/{nonce}/credential`.
//! - [`approve`]: `GET /approve/{nonce}`, `POST /approve/{nonce}/assertion`,
//!   and `POST /approve/{nonce}/cancel`.
//!
//! # Tracing posture
//!
//! Handlers MUST NOT log request bodies, query strings, CSRF tokens, or
//! assertion bytes. The `TraceLayer`
//! is configured in [`crate::start_bridge_register_only`] to log only the request path,
//! not the full URI.

pub(crate) mod approve;
pub(crate) mod healthz;
pub(crate) mod register;

use axum::{
    Json,
    extract::{FromRequest, Request},
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
};
use serde::de::DeserializeOwned;
use serde_json::json;

use crate::csrf::{CSRF_TOKEN_BYTES, CsrfToken};

pub(crate) use approve::{approve_assertion_post, approve_cancel_post, approve_get};
pub(crate) use healthz::healthz;
pub(crate) use register::{register_get, register_post};

/// A JSON refusal: `status` with `{"error": code}`.
pub(crate) fn json_error(status: StatusCode, code: &'static str) -> Response {
    (
        status,
        [("content-type", "application/json")],
        json!({ "error": code }).to_string(),
    )
        .into_response()
}

/// `200 OK` with `{"status":"recorded"}`.
pub(crate) fn json_recorded() -> Response {
    (
        StatusCode::OK,
        [("content-type", "application/json")],
        json!({"status": "recorded"}).to_string(),
    )
        .into_response()
}

/// The token in the `X-Stellar-Approval-CSRF` header, or `None` when the
/// header is absent, not visible ASCII, or not 64 hex characters.
pub(crate) fn parse_csrf_header(headers: &HeaderMap) -> Option<CsrfToken> {
    headers
        .get("x-stellar-approval-csrf")
        .and_then(|value| value.to_str().ok())
        .and_then(|text| CsrfToken::from_hex(text).ok())
}

/// Whether `submitted` equals the entry's stored token, compared in
/// constant time.
pub(crate) fn verify_csrf(submitted: &CsrfToken, expected: [u8; CSRF_TOKEN_BYTES]) -> bool {
    submitted.ct_eq(&CsrfToken::from_bytes(expected)).into()
}

/// The `403 Forbidden` refusal `{"error":"csrf_invalid"}`.
pub(crate) fn csrf_invalid() -> Response {
    json_error(StatusCode::FORBIDDEN, "csrf_invalid")
}

/// A JSON request body whose refusal holds none of the body.
///
/// The rejection of [`axum::Json`] renders the `serde_json` message, which
/// quotes the posted value. This extractor keeps its status and answers
/// `{"error":"invalid_body"}`.
pub(crate) struct JsonBody<T>(T);

impl<S, T> FromRequest<S> for JsonBody<T>
where
    S: Send + Sync,
    T: DeserializeOwned,
{
    type Rejection = Response;

    async fn from_request(request: Request, state: &S) -> Result<Self, Self::Rejection> {
        match Json::<T>::from_request(request, state).await {
            Ok(Json(value)) => Ok(Self(value)),
            Err(rejection) => Err(json_error(rejection.status(), "invalid_body")),
        }
    }
}
