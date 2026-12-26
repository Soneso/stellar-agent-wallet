//! The readiness probe.

use axum::{Json, http::StatusCode};
use serde_json::{Value, json};

/// Answers `{"status":"ok"}`. It needs no token, so it must not say anything
/// about the approval store.
pub(crate) async fn healthz() -> (StatusCode, Json<Value>) {
    (StatusCode::OK, Json(json!({"status": "ok"})))
}
