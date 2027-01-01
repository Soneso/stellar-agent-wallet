//! The hardening headers of every listener's responses.

use std::{
    future::Future,
    pin::Pin,
    task::{Context, Poll},
};

use axum::{
    body::Body,
    http::{Request, Response, header},
};
use tower::{Layer, Service};

/// The policy that keeps a page to its own listener.
///
/// - `default-src 'none'` refuses every resource type not listed.
/// - `script-src 'self'` runs only script files the listener serves, so
///   injected inline script does not run. `'unsafe-inline'` and
///   `'unsafe-eval'` must never be added to it.
/// - `style-src` allows inline styles, because the pages embed their stylesheet.
/// - `connect-src 'self'` limits `fetch` to the listener.
/// - `base-uri 'none'` stops an injected `<base>` from redirecting relative
///   URLs.
/// - `form-action 'none'` blocks form submission; pages post with `fetch`.
/// - `frame-ancestors 'none'` stops another site from framing the page to
///   steal clicks. `X-Frame-Options` does the same in older browsers.
const CSP_VALUE: &str = "default-src 'none'; \
    script-src 'self'; \
    style-src 'self' 'unsafe-inline'; \
    connect-src 'self'; \
    img-src 'self'; \
    base-uri 'none'; \
    form-action 'none'; \
    frame-ancestors 'none'";

/// Tower `Layer` that sets the hardening headers on each response of the
/// service it wraps, whatever its status.
///
/// A layer outside this one answers without them. Apply it last to cover the
/// refusals of the other layers too.
#[derive(Clone, Debug, Default)]
pub struct SecurityHeadersLayer;

impl SecurityHeadersLayer {
    /// Creates the layer.
    #[must_use]
    pub fn new() -> Self {
        Self
    }
}

impl<S> Layer<S> for SecurityHeadersLayer {
    type Service = SecurityHeadersService<S>;

    fn layer(&self, inner: S) -> Self::Service {
        SecurityHeadersService { inner }
    }
}

/// Tower `Service` of [`SecurityHeadersLayer`].
#[derive(Clone, Debug)]
pub struct SecurityHeadersService<S> {
    inner: S,
}

impl<S> Service<Request<Body>> for SecurityHeadersService<S>
where
    S: Service<Request<Body>, Response = Response<Body>> + Clone + Send + 'static,
    S::Future: Send + 'static,
{
    type Response = Response<Body>;
    type Error = S::Error;
    type Future = Pin<Box<dyn Future<Output = Result<Self::Response, Self::Error>> + Send>>;

    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        self.inner.poll_ready(cx)
    }

    fn call(&mut self, req: Request<Body>) -> Self::Future {
        let fut = self.inner.call(req);
        Box::pin(async move {
            let mut resp = fut.await?;
            inject_security_headers(resp.headers_mut());
            Ok(resp)
        })
    }
}

/// Sets the headers, replacing values a handler set, so that no handler can
/// weaken them.
///
/// - `no-store` keeps pages with tokens out of the browser cache.
/// - `nosniff` stops the browser from guessing another content type and running a
///   response as a script.
/// - `no-referrer` keeps a nonce or token in the page's URL out of `Referer`.
fn inject_security_headers(headers: &mut axum::http::HeaderMap) {
    headers.insert(
        header::CACHE_CONTROL,
        axum::http::HeaderValue::from_static("no-store"),
    );
    headers.insert(
        header::HeaderName::from_static("x-content-type-options"),
        axum::http::HeaderValue::from_static("nosniff"),
    );
    headers.insert(
        header::HeaderName::from_static("x-frame-options"),
        axum::http::HeaderValue::from_static("DENY"),
    );
    headers.insert(
        header::REFERRER_POLICY,
        axum::http::HeaderValue::from_static("no-referrer"),
    );
    headers.insert(
        header::CONTENT_SECURITY_POLICY,
        axum::http::HeaderValue::from_static(CSP_VALUE),
    );
}

/// Asserts that `headers` holds each of the five security headers with its
/// exact value.
///
/// The values are written out here and not taken from the layer, so a header
/// that the layer drops or changes fails.
///
/// # Panics
///
/// When a header is missing or has another value.
#[cfg(any(test, feature = "test-helpers"))]
pub fn assert_security_headers(headers: &axum::http::HeaderMap) {
    for (name, value) in [
        ("cache-control", "no-store"),
        ("x-content-type-options", "nosniff"),
        ("x-frame-options", "DENY"),
        ("referrer-policy", "no-referrer"),
        (
            "content-security-policy",
            "default-src 'none'; script-src 'self'; style-src 'self' 'unsafe-inline'; \
             connect-src 'self'; img-src 'self'; base-uri 'none'; form-action 'none'; \
             frame-ancestors 'none'",
        ),
    ] {
        assert_eq!(
            headers.get(name).map(axum::http::HeaderValue::as_bytes),
            Some(value.as_bytes()),
            "{name}"
        );
    }
}

#[cfg(test)]
mod tests {
    #![allow(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        reason = "test-only"
    )]
    use super::*;
    use axum::{Router, http::Request, routing::get};
    use tower::ServiceExt as _;

    fn test_router() -> Router {
        Router::new()
            .route("/", get(|| async { "ok" }))
            .layer(SecurityHeadersLayer::new())
    }

    async fn get_response(router: Router) -> axum::http::Response<Body> {
        let req = Request::builder()
            .uri("/")
            .header(axum::http::header::HOST, "127.0.0.1:8080")
            .body(Body::empty())
            .unwrap();
        router.oneshot(req).await.unwrap()
    }

    #[tokio::test]
    async fn injects_cache_control_no_store() {
        let resp = get_response(test_router()).await;
        let val = resp
            .headers()
            .get(header::CACHE_CONTROL)
            .expect("Cache-Control header must be present")
            .to_str()
            .unwrap();
        assert_eq!(val, "no-store");
    }

    #[tokio::test]
    async fn injects_x_content_type_options() {
        let resp = get_response(test_router()).await;
        let val = resp
            .headers()
            .get("x-content-type-options")
            .expect("X-Content-Type-Options must be present")
            .to_str()
            .unwrap();
        assert_eq!(val, "nosniff");
    }

    #[tokio::test]
    async fn injects_x_frame_options() {
        let resp = get_response(test_router()).await;
        let val = resp
            .headers()
            .get("x-frame-options")
            .expect("X-Frame-Options must be present")
            .to_str()
            .unwrap();
        assert_eq!(val, "DENY");
    }

    #[tokio::test]
    async fn injects_referrer_policy() {
        let resp = get_response(test_router()).await;
        let val = resp
            .headers()
            .get(header::REFERRER_POLICY)
            .expect("Referrer-Policy must be present")
            .to_str()
            .unwrap();
        assert_eq!(val, "no-referrer");
    }

    #[tokio::test]
    async fn injects_csp_matching_exact_constant() {
        let resp = get_response(test_router()).await;
        let val = resp
            .headers()
            .get(header::CONTENT_SECURITY_POLICY)
            .expect("Content-Security-Policy must be present")
            .to_str()
            .unwrap();
        assert_eq!(val, CSP_VALUE, "CSP must match the exact constant");
    }

    #[tokio::test]
    async fn csp_has_no_unsafe_inline_scripts() {
        assert!(CSP_VALUE.contains("script-src 'self'"));
        assert!(!CSP_VALUE.contains("script-src 'self' 'unsafe-inline'"));
        assert!(!CSP_VALUE.contains("unsafe-eval"));
    }

    #[tokio::test]
    async fn all_five_headers_present_on_200() {
        let resp = get_response(test_router()).await;
        assert_eq!(resp.status().as_u16(), 200);
        assert!(
            resp.headers().get(header::CACHE_CONTROL).is_some(),
            "Cache-Control missing"
        );
        assert!(
            resp.headers().get("x-content-type-options").is_some(),
            "X-Content-Type-Options missing"
        );
        assert!(
            resp.headers().get("x-frame-options").is_some(),
            "X-Frame-Options missing"
        );
        assert!(
            resp.headers().get(header::REFERRER_POLICY).is_some(),
            "Referrer-Policy missing"
        );
        assert!(
            resp.headers()
                .get(header::CONTENT_SECURITY_POLICY)
                .is_some(),
            "Content-Security-Policy missing"
        );
    }

    #[tokio::test]
    async fn headers_present_on_404() {
        let router = Router::new().layer(SecurityHeadersLayer::new());
        let req = Request::builder()
            .uri("/nonexistent")
            .header(axum::http::header::HOST, "127.0.0.1:8080")
            .body(Body::empty())
            .unwrap();
        let resp = router.oneshot(req).await.unwrap();
        // axum returns 404 for unregistered routes.
        assert_eq!(resp.status().as_u16(), 404);
        assert!(
            resp.headers()
                .get(header::CONTENT_SECURITY_POLICY)
                .is_some(),
            "CSP must be injected on 404 responses too"
        );
        assert!(
            resp.headers().get(header::CACHE_CONTROL).is_some(),
            "Cache-Control must be injected on 404 responses"
        );
    }
}
