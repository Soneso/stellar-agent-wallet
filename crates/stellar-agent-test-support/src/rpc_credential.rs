//! A mocked RPC endpoint that wants a credential or refuses a request.
//!
//! [`require_rpc_credential`] answers HTTP 401 to a request without
//! [`RPC_CREDENTIAL`]. [`answer_with_status`] answers the requests of one kind
//! with an HTTP status, such as 401 for a credential the endpoint does not
//! accept, and [`assert_hides_endpoint_and_credential`] checks the refusal text.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use wiremock::matchers::{body_partial_json, method};
use wiremock::{Match, Mock, MockServer, Request, ResponseTemplate};

/// The provider credential the credential tests store and require, sent as
/// the value of [`RPC_CREDENTIAL_HEADER`].
pub const RPC_CREDENTIAL: &str = "Bearer mcp-rpc-credential-0123456789";

/// The header that carries [`RPC_CREDENTIAL`].
pub const RPC_CREDENTIAL_HEADER: &str = "X-API-Key";

/// Whether `request` carries [`RPC_CREDENTIAL`] in [`RPC_CREDENTIAL_HEADER`].
#[must_use]
pub fn carries_rpc_credential(request: &Request) -> bool {
    request
        .headers
        .get(RPC_CREDENTIAL_HEADER)
        .is_some_and(|value| value.as_bytes() == RPC_CREDENTIAL.as_bytes())
}

/// Matches a request without [`RPC_CREDENTIAL`].
struct LacksRpcCredential;

impl Match for LacksRpcCredential {
    fn matches(&self, request: &Request) -> bool {
        !carries_rpc_credential(request)
    }
}

/// Answers every request on `server` that lacks [`RPC_CREDENTIAL`] with HTTP
/// 401, ahead of the server's other mocks.
pub async fn require_rpc_credential(server: &MockServer) {
    Mock::given(method("POST"))
        .and(LacksRpcCredential)
        .respond_with(ResponseTemplate::new(401))
        .with_priority(1)
        .mount(server)
        .await;
}

/// Keeps the answer of [`answer_with_status`] in force until it drops.
///
/// wiremock's own scoped mock does not serve here: its guard names a mock by the
/// position at which it was mounted, and a mock with a priority moves the others.
#[must_use]
pub struct StatusAnswer(Arc<AtomicBool>);

impl Drop for StatusAnswer {
    fn drop(&mut self) {
        self.0.store(false, Ordering::SeqCst);
    }
}

/// Answers every request on `server` whose JSON body contains `body` with the
/// HTTP `status`, ahead of the server's other mocks, until the guard drops.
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

/// Asserts that `text` names neither the address of `server` nor
/// [`RPC_CREDENTIAL`].
///
/// # Panics
///
/// Panics if `text` contains one of them.
pub fn assert_hides_endpoint_and_credential(text: &str, server: &MockServer) {
    assert!(!text.contains(&server.address().to_string()), "{text}");
    assert!(!text.contains(RPC_CREDENTIAL), "{text}");
}
