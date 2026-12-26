//! The `Origin` check of a loopback listener, against requests that another
//! site's page sends.
//!
//! A browser sets `Origin` itself, so a page cannot forge it. A page whose name
//! was rebound to `127.0.0.1` still sends its own name.

use std::{
    future::Future,
    net::SocketAddr,
    pin::Pin,
    task::{Context, Poll},
};

use axum::{
    body::Body,
    http::{Method, Request, Response, StatusCode},
};
use tower::{Layer, Service};

use crate::signed_origin::rejection;

/// Tower `Layer` that admits a request other than `GET` and `HEAD` only when
/// `Origin` is `http://127.0.0.1:<port>` or `http://localhost:<port>`.
///
/// Any other value, and a missing header, gets `403 Forbidden` with
/// `{"error":"origin_header_rejected"}`, and the inner service does not run.
///
/// `GET` and `HEAD` pass whatever `Origin` says, because browsers do not
/// reliably send it on same-origin reads. A handler for them must not change
/// state.
///
/// `[::1]` is not admitted, because no URL the wallet emits uses it.
#[derive(Clone, Debug)]
pub struct OriginHeaderAllowlistLayer {
    bound_addr: SocketAddr,
}

impl OriginHeaderAllowlistLayer {
    /// Creates the layer for the port of `bound_addr`; the address is not read.
    ///
    /// Pass the bound address, not a requested port `0`.
    #[must_use]
    pub fn new(bound_addr: SocketAddr) -> Self {
        Self { bound_addr }
    }
}

impl<S> Layer<S> for OriginHeaderAllowlistLayer {
    type Service = OriginHeaderAllowlistService<S>;

    fn layer(&self, inner: S) -> Self::Service {
        OriginHeaderAllowlistService {
            inner,
            bound_addr: self.bound_addr,
        }
    }
}

/// Tower `Service` of [`OriginHeaderAllowlistLayer`].
#[derive(Clone, Debug)]
pub struct OriginHeaderAllowlistService<S> {
    inner: S,
    bound_addr: SocketAddr,
}

impl<S> Service<Request<Body>> for OriginHeaderAllowlistService<S>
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
        let method = req.method().clone();
        let port = self.bound_addr.port();

        if method == Method::GET || method == Method::HEAD {
            return Box::pin(self.inner.call(req));
        }

        let allowed = origin_is_allowed(req.headers(), port);
        if !allowed {
            let resp = rejection(StatusCode::FORBIDDEN, "origin_header_rejected");
            return Box::pin(async move { Ok(resp) });
        }

        Box::pin(self.inner.call(req))
    }
}

/// The scheme must be lowercase, as browsers send it.
fn origin_is_allowed(headers: &axum::http::HeaderMap, port: u16) -> bool {
    let Some(origin_value) = headers.get(axum::http::header::ORIGIN) else {
        return false;
    };
    let Ok(origin_str) = origin_value.to_str() else {
        return false;
    };
    let v4_form = format!("http://127.0.0.1:{port}");

    if origin_str == v4_form {
        return true;
    }

    if let Some(rest) = origin_str.strip_prefix("http://") {
        let localhost_rest = format!("localhost:{port}");
        if rest.eq_ignore_ascii_case(&localhost_rest) {
            return true;
        }
    }

    false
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
    use axum::{
        Router,
        body::to_bytes,
        http::{Request, header},
        routing::get,
    };
    use tower::ServiceExt as _;

    fn test_router(port: u16) -> Router {
        let bound: SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();
        Router::new()
            .route("/", get(|| async { "ok" }))
            .route("/post", axum::routing::post(|| async { "ok" }))
            .layer(OriginHeaderAllowlistLayer::new(bound))
    }

    async fn do_post(router: Router, origin: Option<&str>) -> u16 {
        let mut builder = Request::builder()
            .method("POST")
            .uri("/post")
            .header(header::HOST, "127.0.0.1:8080");
        if let Some(o) = origin {
            builder = builder.header(header::ORIGIN, o);
        }
        let req = builder.body(Body::empty()).unwrap();
        let resp = router.oneshot(req).await.unwrap();
        resp.status().as_u16()
    }

    async fn do_get(router: Router, origin: Option<&str>) -> u16 {
        let mut builder = Request::builder()
            .method("GET")
            .uri("/")
            .header(header::HOST, "127.0.0.1:8080");
        if let Some(o) = origin {
            builder = builder.header(header::ORIGIN, o);
        }
        let req = builder.body(Body::empty()).unwrap();
        let resp = router.oneshot(req).await.unwrap();
        resp.status().as_u16()
    }

    #[tokio::test]
    async fn accepts_loopback_origin_on_post() {
        let status = do_post(test_router(8080), Some("http://127.0.0.1:8080")).await;
        assert_eq!(status, 200, "loopback origin should be accepted on POST");
    }

    #[tokio::test]
    async fn accepts_localhost_origin_on_post() {
        let status = do_post(test_router(8080), Some("http://localhost:8080")).await;
        assert_eq!(status, 200, "localhost origin should be accepted on POST");
    }

    #[tokio::test]
    async fn accepts_uppercase_localhost_origin_on_post() {
        let status = do_post(test_router(8080), Some("http://LOCALHOST:8080")).await;
        assert_eq!(
            status, 200,
            "uppercase LOCALHOST should be accepted (RFC 9110 §7.2)"
        );
        let status_mixed = do_post(test_router(8080), Some("http://LocalHost:8080")).await;
        assert_eq!(
            status_mixed, 200,
            "mixed-case LocalHost should be accepted (RFC 9110 §7.2)"
        );
    }

    #[tokio::test]
    async fn rejects_https_scheme_on_post() {
        let status = do_post(test_router(8080), Some("https://127.0.0.1:8080")).await;
        assert_eq!(status, 403, "https scheme should be rejected");
    }

    #[tokio::test]
    async fn rejects_https_localhost_scheme_on_post() {
        let req = Request::builder()
            .method("POST")
            .uri("/post")
            .header(header::HOST, "localhost:8080")
            .header(header::ORIGIN, "https://localhost:8080")
            .body(Body::empty())
            .unwrap();
        let resp = test_router(8080).oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::FORBIDDEN);
        let body = to_bytes(resp.into_body(), 1024).await.unwrap();
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(&body).unwrap(),
            serde_json::json!({"error": "origin_header_rejected"})
        );
    }

    #[tokio::test]
    async fn rejects_wrong_port_on_post() {
        let status = do_post(test_router(8080), Some("http://127.0.0.1:9999")).await;
        assert_eq!(status, 403, "wrong port should be rejected");
    }

    #[tokio::test]
    async fn rejects_foreign_origin_on_post() {
        let status = do_post(test_router(8080), Some("http://example.com:8080")).await;
        assert_eq!(status, 403, "foreign origin should be rejected");
    }

    #[tokio::test]
    async fn rejects_dns_rebind_subdomain_on_post() {
        let status = do_post(
            test_router(8080),
            Some("http://rebound.attacker.example:8080"),
        )
        .await;
        assert_eq!(status, 403, "DNS-rebind subdomain should be rejected");
    }

    #[tokio::test]
    async fn accepts_get_without_origin() {
        // GET without Origin: allowed (browsers don't reliably send it).
        let status = do_get(test_router(8080), None).await;
        assert_eq!(status, 200, "GET without Origin should be allowed");
    }

    #[tokio::test]
    async fn rejects_post_without_origin() {
        let status = do_post(test_router(8080), None).await;
        assert_eq!(status, 403, "POST without Origin should be rejected");
    }

    /// An `Origin` header that is not valid UTF-8 fails `HeaderValue::to_str`
    /// and is rejected, never panics.
    #[tokio::test]
    async fn rejects_non_utf8_origin_header() {
        let bound: SocketAddr = "127.0.0.1:8080".parse().unwrap();
        let router = Router::new()
            .route("/post", axum::routing::post(|| async { "ok" }))
            .layer(OriginHeaderAllowlistLayer::new(bound));
        let req = Request::builder()
            .method("POST")
            .uri("/post")
            .header(header::HOST, "127.0.0.1:8080")
            .header(
                header::ORIGIN,
                axum::http::HeaderValue::from_bytes(&[0x80, 0x81, 0x82]).unwrap(),
            )
            .body(Body::empty())
            .unwrap();
        let resp = router.oneshot(req).await.unwrap();
        assert_eq!(resp.status().as_u16(), 403);
    }

    #[tokio::test]
    async fn rejection_body_is_json() {
        let router = test_router(8080);
        let req = Request::builder()
            .method("POST")
            .uri("/post")
            .header(header::HOST, "127.0.0.1:8080")
            .header(header::ORIGIN, "http://attacker.example:8080")
            .body(Body::empty())
            .unwrap();
        let resp = router.oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::FORBIDDEN);
        let body_bytes = to_bytes(resp.into_body(), 1024).await.unwrap();
        let body_str = std::str::from_utf8(&body_bytes).unwrap();
        let parsed: serde_json::Value = serde_json::from_str(body_str).unwrap();
        assert_eq!(
            parsed,
            serde_json::json!({"error": "origin_header_rejected"}),
            "rejection body should be {{\"error\":\"origin_header_rejected\"}}"
        );
    }
}
