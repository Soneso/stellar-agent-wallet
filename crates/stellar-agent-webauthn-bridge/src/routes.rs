//! The bridge's routes.
//!
//! | Method | Path | Answer |
//! |--------|------|--------|
//! | `GET`  | `/healthz` | readiness |
//! | `GET`  | `/register/{nonce}` | the registration page |
//! | `POST` | `/register/{nonce}/credential` | records a new passkey |
//! | `GET`  | `/approve/{nonce}` | the approval page |
//! | `POST` | `/approve/{nonce}/assertion` | records an assertion |
//! | `POST` | `/approve/{nonce}/cancel` | removes the entry |
//! | `GET`  | `/static/webauthn.js` | the vendored WebAuthn library |
//! | `GET`  | `/static/glue.js` | the wallet's page script |

use axum::{
    Router,
    http::StatusCode,
    response::IntoResponse,
    routing::{get, post},
};

use crate::{BridgeState, handlers, web};

/// The routes without any check. [`crate::build_router`] adds the layers, and
/// nothing may serve this router without them.
pub(crate) fn build_router() -> Router<BridgeState> {
    Router::new()
        .route("/healthz", get(handlers::healthz))
        .route("/register/{nonce}", get(handlers::register_get))
        .route(
            "/register/{nonce}/credential",
            post(handlers::register_post),
        )
        .route("/approve/{nonce}", get(handlers::approve_get))
        .route(
            "/approve/{nonce}/assertion",
            post(handlers::approve_assertion_post),
        )
        .route(
            "/approve/{nonce}/cancel",
            post(handlers::approve_cancel_post),
        )
        .route("/static/webauthn.js", get(static_webauthn_bundle))
        .route("/static/glue.js", get(static_wallet_glue))
}

// The security headers forbid caching, so a page loaded after an update of the
// wallet does not take an older script from the cache.

async fn static_webauthn_bundle() -> impl IntoResponse {
    (
        StatusCode::OK,
        [("content-type", "application/javascript; charset=utf-8")],
        web::SIMPLEWEBAUTHN_BUNDLE,
    )
}

async fn static_wallet_glue() -> impl IntoResponse {
    (
        StatusCode::OK,
        [("content-type", "application/javascript; charset=utf-8")],
        web::WALLET_GLUE_JS,
    )
}
