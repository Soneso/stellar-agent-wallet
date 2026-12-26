//! The request handlers.
//!
//! A handler must not log a nonce, a CSRF token, a query string or anything from a
//! request body. It may log at `debug` which step refused, but never the reason
//! that the WebAuthn verification gives.
//!
//! A JSON body is parsed before the CSRF token is checked, so a malformed one is
//! reported to a sender without a token.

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

pub(crate) fn json_error(status: StatusCode, code: &'static str) -> Response {
    (
        status,
        [("content-type", "application/json")],
        json!({ "error": code }).to_string(),
    )
        .into_response()
}

pub(crate) fn json_recorded() -> Response {
    (
        StatusCode::OK,
        [("content-type", "application/json")],
        json!({"status": "recorded"}).to_string(),
    )
        .into_response()
}

/// The token in the `X-Stellar-Approval-CSRF` header, or `None` when it is
/// absent or malformed. The caller must refuse for `None`.
pub(crate) fn parse_csrf_header(headers: &HeaderMap) -> Option<CsrfToken> {
    headers
        .get("x-stellar-approval-csrf")
        .and_then(|value| value.to_str().ok())
        .and_then(|text| CsrfToken::from_hex(text).ok())
}

pub(crate) fn verify_csrf(submitted: &CsrfToken, expected: [u8; CSRF_TOKEN_BYTES]) -> bool {
    submitted.ct_eq(&CsrfToken::from_bytes(expected)).into()
}

pub(crate) fn csrf_invalid() -> Response {
    json_error(StatusCode::FORBIDDEN, "csrf_invalid")
}

/// A JSON body whose refusal quotes nothing from it.
///
/// The refusal of [`axum::Json`] can quote the posted value. This one keeps the
/// status and answers `{"error":"invalid_body"}`.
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
