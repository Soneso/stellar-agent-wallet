//! A mocked RPC endpoint that requires a credential or refuses a request.
//!
//! These mocks have priority 1. They win over mocks with the default priority,
//! but not over one of priority 1 that was mounted earlier.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use wiremock::matchers::{body_partial_json, method};
use wiremock::{Match, Mock, MockServer, Request, ResponseTemplate};

/// The credential that [`require_rpc_credential`] expects.
pub const RPC_CREDENTIAL: &str = "Bearer mcp-rpc-credential-0123456789";

/// The header that carries [`RPC_CREDENTIAL`].
pub const RPC_CREDENTIAL_HEADER: &str = "X-API-Key";

/// Whether `request` carries the expected credential.
#[must_use]
pub fn carries_rpc_credential(request: &Request) -> bool {
    request
        .headers
        .get(RPC_CREDENTIAL_HEADER)
        .is_some_and(|value| value.as_bytes() == RPC_CREDENTIAL.as_bytes())
}

struct LacksRpcCredential;

impl Match for LacksRpcCredential {
    fn matches(&self, request: &Request) -> bool {
        !carries_rpc_credential(request)
    }
}

/// Answers each `POST` request without [`RPC_CREDENTIAL`] with HTTP 401.
///
/// A request with the credential goes to the other mocks of `server`.
pub async fn require_rpc_credential(server: &MockServer) {
    Mock::given(method("POST"))
        .and(LacksRpcCredential)
        .respond_with(ResponseTemplate::new(401))
        .with_priority(1)
        .mount(server)
        .await;
}

/// Ends the answer of [`answer_with_status`] when it drops.
///
/// The scoped mock of wiremock would not work here. Its guard finds a mock by the
/// position where it was mounted, and a mock with a priority moves the others.
#[must_use]
pub struct StatusAnswer(Arc<AtomicBool>);

impl Drop for StatusAnswer {
    fn drop(&mut self) {
        self.0.store(false, Ordering::SeqCst);
    }
}

/// Answers each request whose JSON body contains `body` with an HTTP status,
/// until the returned guard drops.
pub async fn answer_with_status(
    server: &MockServer,
    body: serde_json::Value,
    status: u16,
) -> StatusAnswer {
    let active = Arc::new(AtomicBool::new(true));
    let in_force = Arc::clone(&active);
    Mock::given(body_partial_json(body))
        .and(move |_: &Request| in_force.load(Ordering::SeqCst))
        .respond_with(ResponseTemplate::new(status))
        .with_priority(1)
        .mount(server)
        .await;
    StatusAnswer(active)
}

/// Asserts that `text` holds neither the address of `server` nor
/// [`RPC_CREDENTIAL`].
///
/// The address is `127.0.0.1:<port>`. A test that reaches the server under
/// `localhost` has to check that form itself.
///
/// # Panics
///
/// Panics with `text` if it contains one of them.
pub fn assert_hides_endpoint_and_credential(text: &str, server: &MockServer) {
    assert!(!text.contains(&server.address().to_string()), "{text}");
    assert!(!text.contains(RPC_CREDENTIAL), "{text}");
}
