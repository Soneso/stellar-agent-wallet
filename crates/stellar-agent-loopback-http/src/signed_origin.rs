//! The `Host` and `Origin` checks of a listener served at one HTTPS origin.
//!
//! The origin is `https://<host>[:<port>]`, lowercase, without the default port
//! 443. The caller must pass that form. Both layers compare exact bytes, and
//! browsers send this spelling.

use std::{
    future::Future,
    pin::Pin,
    sync::Arc,
    task::{Context, Poll},
};

use axum::{
    body::Body,
    http::{HeaderMap, Method, Request, Response, StatusCode, header},
    response::IntoResponse,
};
use serde_json::json;
use tower::{Layer, Service};

const SCHEME: &str = "https://";

/// The answer of every `Host` and `Origin` refusal in this crate:
/// `{"error": error}` with `status`.
pub(crate) fn rejection(status: StatusCode, error: &str) -> Response<Body> {
    Response::builder()
        .status(status)
        .header("content-type", "application/json")
        .body(Body::from(json!({ "error": error }).to_string()))
        .unwrap_or_else(|_| {
            // Unreachable: the header is fixed and `status` is valid.
            (status, "").into_response()
        })
}

fn header_text<'a>(headers: &'a HeaderMap, name: &header::HeaderName) -> Option<&'a str> {
    headers.get(name).and_then(|value| value.to_str().ok())
}

/// Tower `Layer` that admits a request only when `Host` is the authority of one
/// HTTPS origin, its port included.
///
/// Any other value, and a missing header, gets the refusal of
/// [`crate::host_header::HostHeaderAllowlistLayer`].
#[derive(Clone, Debug)]
pub struct SignedHostLayer {
    authority: Option<Arc<str>>,
}

impl SignedHostLayer {
    /// Creates the layer for `origin`. An `origin` without `https://` admits no
    /// request.
    #[must_use]
    pub fn new(origin: &str) -> Self {
        Self {
            authority: origin.strip_prefix(SCHEME).map(Arc::from),
        }
    }
}

impl<S> Layer<S> for SignedHostLayer {
    type Service = SignedHostService<S>;

    fn layer(&self, inner: S) -> Self::Service {
        SignedHostService {
            inner,
            authority: self.authority.clone(),
        }
    }
}

/// Tower `Service` of [`SignedHostLayer`].
#[derive(Clone, Debug)]
pub struct SignedHostService<S> {
    inner: S,
    authority: Option<Arc<str>>,
}

impl<S> Service<Request<Body>> for SignedHostService<S>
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
        let admitted = self
            .authority
            .as_deref()
            .is_some_and(|authority| header_text(req.headers(), &header::HOST) == Some(authority));
        if !admitted {
            let response = rejection(StatusCode::MISDIRECTED_REQUEST, "host_header_rejected");
            return Box::pin(async move { Ok(response) });
        }
        Box::pin(self.inner.call(req))
    }
}

/// Tower `Layer` that admits only the `Origin` of one HTTPS origin.
///
/// `GET` and `HEAD` pass without the header, because browsers do not reliably
/// send it on same-origin reads. With another origin they are refused, unlike
/// in [`crate::origin_header::OriginHeaderAllowlistLayer`]. A refusal has the
/// same form as there.
#[derive(Clone, Debug)]
pub struct SignedOriginLayer {
    origin: Option<Arc<str>>,
}

impl SignedOriginLayer {
    /// Creates the layer for `origin`. An `origin` without `https://` admits no
    /// request.
    #[must_use]
    pub fn new(origin: &str) -> Self {
        Self {
            origin: origin.starts_with(SCHEME).then(|| Arc::from(origin)),
        }
    }
}

impl<S> Layer<S> for SignedOriginLayer {
    type Service = SignedOriginService<S>;

    fn layer(&self, inner: S) -> Self::Service {
        SignedOriginService {
            inner,
            origin: self.origin.clone(),
        }
    }
}

/// Tower `Service` of [`SignedOriginLayer`].
#[derive(Clone, Debug)]
pub struct SignedOriginService<S> {
    inner: S,
    origin: Option<Arc<str>>,
}

impl<S> Service<Request<Body>> for SignedOriginService<S>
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
        let read = req.method() == Method::GET || req.method() == Method::HEAD;
        let admitted = match (self.origin.as_deref(), req.headers().get(header::ORIGIN)) {
            (None, _) => false,
            (Some(_), None) => read,
            (Some(origin), Some(value)) => value.as_bytes() == origin.as_bytes(),
        };
        if !admitted {
            let response = rejection(StatusCode::FORBIDDEN, "origin_header_rejected");
            return Box::pin(async move { Ok(response) });
        }
        Box::pin(self.inner.call(req))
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
    use axum::{
        Router,
        body::to_bytes,
        routing::{get, post},
    };
    use tower::ServiceExt as _;

    const DEFAULT_PORT_ORIGIN: &str = "https://approve.example.invalid";
    const PORT_ORIGIN: &str = "https://approve.example.invalid:8443";

    /// The status and JSON body of `request` through `router`.
    async fn send(router: Router, request: Request<Body>) -> (u16, serde_json::Value) {
        let response = router.oneshot(request).await.unwrap();
        let status = response.status().as_u16();
        let bytes = to_bytes(response.into_body(), 1024).await.unwrap();
        (
            status,
            serde_json::from_slice(&bytes).unwrap_or(serde_json::Value::Null),
        )
    }

    fn host_router(origin: &str) -> Router {
        Router::new()
            .route("/", get(|| async { "ok" }))
            .layer(SignedHostLayer::new(origin))
    }

    async fn host_status(origin: &str, host: Option<&str>) -> (u16, serde_json::Value) {
        let mut builder = Request::builder().uri("/");
        if let Some(host) = host {
            builder = builder.header(header::HOST, host);
        }
        send(host_router(origin), builder.body(Body::empty()).unwrap()).await
    }

    /// The Host layer admits exactly the signed authority, with its port
    /// when the origin names one, and refuses every other form with 421 and
    /// `host_header_rejected`.
    #[tokio::test]
    async fn signed_origin_host_admits_only_the_signed_authority() {
        let rejected = json!({"error": "host_header_rejected"});
        for (origin, authority) in [
            (DEFAULT_PORT_ORIGIN, "approve.example.invalid"),
            (PORT_ORIGIN, "approve.example.invalid:8443"),
        ] {
            let (status, _) = host_status(origin, Some(authority)).await;
            assert_eq!(status, 200, "{origin} admits {authority}");
        }
        let refused: [(&str, Option<&str>); 13] = [
            (PORT_ORIGIN, Some("approve.example.invalid")),
            (PORT_ORIGIN, Some("approve.example.invalid:443")),
            (PORT_ORIGIN, Some("approve.example.invalid:8444")),
            (PORT_ORIGIN, Some("APPROVE.example.invalid:8443")),
            (PORT_ORIGIN, Some("user@approve.example.invalid:8443")),
            (PORT_ORIGIN, Some("attacker.example:8443")),
            (
                PORT_ORIGIN,
                Some("approve.example.invalid.attacker.example:8443"),
            ),
            (PORT_ORIGIN, Some("127.0.0.1:8443")),
            (PORT_ORIGIN, Some("https://approve.example.invalid:8443")),
            (PORT_ORIGIN, None),
            (DEFAULT_PORT_ORIGIN, Some("approve.example.invalid:443")),
            (DEFAULT_PORT_ORIGIN, Some("Approve.example.invalid")),
            (
                "http://approve.example.invalid",
                Some("approve.example.invalid"),
            ),
        ];
        for (origin, host) in refused {
            let (status, body) = host_status(origin, host).await;
            assert_eq!((status, &body), (421, &rejected), "{origin} with {host:?}");
        }
    }

    fn origin_router(origin: &str) -> Router {
        Router::new()
            .route("/", get(|| async { "ok" }))
            .route("/post", post(|| async { "ok" }))
            .layer(SignedOriginLayer::new(origin))
    }

    async fn origin_status(
        origin: &str,
        method: &str,
        header_value: Option<&str>,
    ) -> (u16, serde_json::Value) {
        let path = if method == "POST" { "/post" } else { "/" };
        let mut builder = Request::builder().method(method).uri(path);
        if let Some(value) = header_value {
            builder = builder.header(header::ORIGIN, value);
        }
        send(origin_router(origin), builder.body(Body::empty()).unwrap()).await
    }

    /// The Origin layer admits exactly the signed origin on every method,
    /// passes GET and HEAD without an Origin, and refuses every other form
    /// with 403 and `origin_header_rejected`.
    #[tokio::test]
    async fn signed_origin_origin_admits_only_the_signed_origin() {
        let rejected = json!({"error": "origin_header_rejected"});
        for origin in [DEFAULT_PORT_ORIGIN, PORT_ORIGIN] {
            for method in ["GET", "HEAD", "POST"] {
                let (status, _) = origin_status(origin, method, Some(origin)).await;
                assert_eq!(status, 200, "{method} from {origin}");
            }
            for method in ["GET", "HEAD"] {
                let (status, _) = origin_status(origin, method, None).await;
                assert_eq!(status, 200, "{method} without Origin at {origin}");
            }
            let (status, body) = origin_status(origin, "POST", None).await;
            assert_eq!(
                (status, &body),
                (403, &rejected),
                "POST without Origin at {origin}"
            );
        }
        let refused: [(&str, &str); 10] = [
            (PORT_ORIGIN, "https://approve.example.invalid"),
            (PORT_ORIGIN, "https://approve.example.invalid:443"),
            (PORT_ORIGIN, "https://approve.example.invalid:8444"),
            (PORT_ORIGIN, "https://APPROVE.example.invalid:8443"),
            (PORT_ORIGIN, "https://user@approve.example.invalid:8443"),
            (PORT_ORIGIN, "https://attacker.example:8443"),
            (PORT_ORIGIN, "http://approve.example.invalid:8443"),
            (PORT_ORIGIN, "null"),
            (DEFAULT_PORT_ORIGIN, "https://approve.example.invalid:443"),
            (DEFAULT_PORT_ORIGIN, "http://approve.example.invalid"),
        ];
        for (origin, value) in refused {
            for method in ["GET", "HEAD", "POST"] {
                let (status, body) = origin_status(origin, method, Some(value)).await;
                // A response to HEAD carries no body.
                let expected = if method == "HEAD" {
                    serde_json::Value::Null
                } else {
                    rejected.clone()
                };
                assert_eq!(
                    (status, &body),
                    (403, &expected),
                    "{method} from {value} at {origin}"
                );
            }
        }
        for method in ["GET", "POST"] {
            let (status, body) = origin_status(
                "http://approve.example.invalid",
                method,
                Some("http://approve.example.invalid"),
            )
            .await;
            assert_eq!(
                (status, &body),
                (403, &rejected),
                "{method} at an origin without https"
            );
        }
    }
}
