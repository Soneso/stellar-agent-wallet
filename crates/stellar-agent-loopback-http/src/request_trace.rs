//! The path label of a listener's request span.

use axum::extract::MatchedPath;
use axum::http::Request;

/// The label of a request that matched no route.
pub const UNMATCHED_ROUTE_LABEL: &str = "[unmatched]";

/// The matched route template, such as `/register/{nonce}`, or
/// [`UNMATCHED_ROUTE_LABEL`].
///
/// Record this in a span, never the path. The path can carry a bootstrap token
/// or an approval nonce, and a log would keep it.
///
/// Call it in a layer applied with `Router::layer`. A layer around the whole
/// router runs before routing and always gets the unmatched label.
#[must_use]
pub fn route_label<B>(request: &Request<B>) -> &str {
    request
        .extensions()
        .get::<MatchedPath>()
        .map_or(UNMATCHED_ROUTE_LABEL, MatchedPath::as_str)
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
        body::Body,
        http::{HeaderValue, Response},
        middleware::{self, Next},
        routing::get,
    };
    use tower::ServiceExt as _;

    const SECRET: &str = "Zm9vYmFyYmF6cXV4cXV1eA";

    /// A router whose route-level middleware echoes [`route_label`] in a
    /// response header, the position a request span occupies.
    fn router() -> Router {
        Router::new()
            .route("/register/{nonce}", get(|| async { "ok" }))
            .route("/register/{nonce}/credential", get(|| async { "ok" }))
            .route("/healthz", get(|| async { "ok" }))
            .layer(middleware::from_fn(
                |request: Request<Body>, next: Next| async move {
                    let label = HeaderValue::from_str(route_label(&request)).unwrap();
                    let mut response: Response<Body> = next.run(request).await;
                    response.headers_mut().insert("x-route-label", label);
                    response
                },
            ))
    }

    async fn label_for(path: &str) -> String {
        let response = router()
            .oneshot(Request::builder().uri(path).body(Body::empty()).unwrap())
            .await
            .unwrap();
        response
            .headers()
            .get("x-route-label")
            .expect("the route-level middleware ran")
            .to_str()
            .unwrap()
            .to_owned()
    }

    /// A matched request yields its template, never the captured segment.
    #[tokio::test]
    async fn matched_request_records_the_template() {
        assert_eq!(
            label_for(&format!("/register/{SECRET}")).await,
            "/register/{nonce}"
        );
        assert_eq!(
            label_for(&format!("/register/{SECRET}/credential?x={SECRET}")).await,
            "/register/{nonce}/credential"
        );
        assert_eq!(label_for("/healthz").await, "/healthz");
    }

    /// A registered path asked with a method its route does not serve still
    /// yields the template: routing matched the path before the method
    /// check refused it.
    #[tokio::test]
    async fn method_mismatch_records_the_template() {
        let response = router()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri(format!("/register/{SECRET}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(
            response.status(),
            axum::http::StatusCode::METHOD_NOT_ALLOWED
        );
        assert_eq!(
            response.headers().get("x-route-label").unwrap(),
            "/register/{nonce}"
        );
    }

    /// A request that matches no route yields the fixed label.
    #[tokio::test]
    async fn unmatched_request_records_the_fixed_label() {
        assert_eq!(
            label_for(&format!("/missing/{SECRET}")).await,
            UNMATCHED_ROUTE_LABEL
        );
    }

    /// Outside routing, with no matched path in the extensions, the label is
    /// the fixed one.
    #[test]
    fn request_without_routing_records_the_fixed_label() {
        let request = Request::builder()
            .uri(format!("/register/{SECRET}"))
            .body(())
            .unwrap();
        assert_eq!(route_label(&request), UNMATCHED_ROUTE_LABEL);
    }
}
