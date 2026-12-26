//! Answers of a mocked Stellar RPC endpoint, and readers for its requests.
//!
//! The RPC client rejects an answer whose JSON-RPC `id` differs from that of its
//! request, and it counts the IDs up from 0. A fixed response body therefore fits
//! one request alone. The responders here copy the `id` of the request.

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use async_trait::async_trait;
use wiremock::{Request, Respond, ResponseTemplate};

/// Counts the requests for the RPC method `rpc` that `server` has received.
///
/// A request without a JSON body is not counted.
///
/// # Panics
///
/// Panics if `server` does not record requests.
#[expect(
    clippy::expect_used,
    reason = "tests require wiremock request recording"
)]
pub async fn rpc_request_count(server: &wiremock::MockServer, rpc: &str) -> usize {
    server
        .received_requests()
        .await
        .expect("request recording is enabled")
        .iter()
        .filter(|request| {
            serde_json::from_slice::<serde_json::Value>(&request.body)
                .ok()
                .is_some_and(|body| body["method"] == rpc)
        })
        .count()
}

/// Returns the body of each request that `rpc` has received, in order.
///
/// # Panics
///
/// Panics if `rpc` does not record requests or a body is not JSON.
#[expect(
    clippy::unwrap_used,
    reason = "tests require recorded JSON-RPC requests"
)]
pub async fn rpc_requests(rpc: &wiremock::MockServer) -> Vec<serde_json::Value> {
    rpc.received_requests()
        .await
        .unwrap()
        .iter()
        .map(|request| serde_json::from_slice(&request.body).unwrap())
        .collect()
}

/// Returns the base64 envelope of each `sendTransaction` request.
///
/// # Panics
///
/// The iterator panics at a `sendTransaction` request without a transaction.
#[expect(clippy::unwrap_used, reason = "a submission names its transaction")]
pub fn sent_envelopes(requests: &[serde_json::Value]) -> impl Iterator<Item = &str> {
    requests
        .iter()
        .filter(|request| request["method"] == "sendTransaction")
        .map(|request| request["params"]["transaction"].as_str().unwrap())
}

/// Answers every request with one fixed JSON-RPC `result`.
///
/// It does not look at the method. Restrict the mock with a matcher when the flow
/// calls more than one.
pub struct EchoIdResponder {
    result: Arc<serde_json::Value>,
}

impl EchoIdResponder {
    /// Creates a responder that returns `result`.
    #[must_use]
    pub fn new(result: serde_json::Value) -> Self {
        Self {
            result: Arc::new(result),
        }
    }
}

#[async_trait]
impl Respond for EchoIdResponder {
    fn respond(&self, request: &Request) -> ResponseTemplate {
        let req_id = serde_json::from_slice::<serde_json::Value>(&request.body)
            .ok()
            .and_then(|value| value.get("id").cloned())
            .unwrap_or_else(|| serde_json::json!(1));

        ResponseTemplate::new(200)
            .set_body_json(serde_json::json!({
                "jsonrpc": "2.0",
                "id": req_id,
                "result": *self.result,
            }))
            .insert_header("content-type", "application/json")
    }
}

/// Answers `getLedgerEntries` with the registered entries of the requested keys,
/// in the order of the request.
///
/// A key without an entry is left out, as a real endpoint does for an absent
/// entry. The reported latest ledger is 100. Without a limit from
/// [`Self::answering`], every other method gets the JSON-RPC error `-32601`.
#[derive(Clone, Debug, Default)]
pub struct KeyedLedgerEntriesResponder {
    entries: Arc<std::collections::HashMap<String, serde_json::Value>>,
    answered: Option<(usize, Duration)>,
    seen: Arc<AtomicUsize>,
}

impl KeyedLedgerEntriesResponder {
    /// Creates a responder without entries.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Registers `entry` under its own `key` field.
    ///
    /// The entry has the form of the RPC answer, with `xdr` and the ledger
    /// numbers.
    ///
    /// # Panics
    ///
    /// Panics if `entry` has no string `key`.
    #[must_use]
    #[allow(
        clippy::panic,
        reason = "test-helper fixture constructor exposes a documented panic path"
    )]
    pub fn with_entry(self, entry: serde_json::Value) -> Self {
        let key = entry
            .get("key")
            .and_then(serde_json::Value::as_str)
            .map(ToOwned::to_owned)
            .unwrap_or_else(|| panic!("ledger entry fixture has no string `key` field"));
        self.with_entry_for_key(key, entry)
    }

    /// Answers only the first `answered` requests. Each later one gets the
    /// JSON-RPC error `-32603` after `delay`.
    ///
    /// Requests of every method count, and clones share the count.
    #[must_use]
    pub fn answering(mut self, answered: usize, delay: Duration) -> Self {
        self.answered = Some((answered, delay));
        self
    }

    /// Starts a mock server that answers every `POST` request with this responder.
    pub async fn serve(self) -> wiremock::MockServer {
        let server = wiremock::MockServer::start().await;
        wiremock::Mock::given(wiremock::matchers::method("POST"))
            .respond_with(self)
            .mount(&server)
            .await;
        server
    }

    /// Starts a mock server that answers its first `answered` requests with this
    /// responder and each later one with `later`.
    ///
    /// # Panics
    ///
    /// Panics if `answered` is zero.
    pub async fn serve_then(self, answered: u64, later: Self) -> wiremock::MockServer {
        let server = wiremock::MockServer::start().await;
        wiremock::Mock::given(wiremock::matchers::method("POST"))
            .respond_with(self)
            .up_to_n_times(answered)
            .mount(&server)
            .await;
        wiremock::Mock::given(wiremock::matchers::method("POST"))
            .respond_with(later)
            .mount(&server)
            .await;
        server
    }

    /// Registers `entry` for a request of `key`, whatever `key` field the entry
    /// has. This lets a test return the entry of another key.
    #[must_use]
    pub fn with_entry_for_key(mut self, key: impl Into<String>, entry: serde_json::Value) -> Self {
        Arc::make_mut(&mut self.entries).insert(key.into(), entry);
        self
    }
}

#[async_trait]
impl Respond for KeyedLedgerEntriesResponder {
    fn respond(&self, request: &Request) -> ResponseTemplate {
        let body = serde_json::from_slice::<serde_json::Value>(&request.body)
            .unwrap_or_else(|_| serde_json::json!({}));
        let req_id = body
            .get("id")
            .cloned()
            .unwrap_or_else(|| serde_json::json!(1));

        let seen = self.seen.fetch_add(1, Ordering::SeqCst);
        if let Some((_, delay)) = self.answered.filter(|(answered, _)| seen >= *answered) {
            return ResponseTemplate::new(200)
                .set_delay(delay)
                .set_body_json(serde_json::json!({
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "error": {"code": -32603, "message": "fixture fault"},
                }));
        }

        let payload =
            if body.get("method").and_then(serde_json::Value::as_str) == Some("getLedgerEntries") {
                let requested = body
                    .get("params")
                    .and_then(|p| p.get("keys"))
                    .and_then(serde_json::Value::as_array)
                    .cloned()
                    .unwrap_or_default();
                let entries: Vec<serde_json::Value> = requested
                    .iter()
                    .filter_map(serde_json::Value::as_str)
                    .filter_map(|key| self.entries.get(key).cloned())
                    .collect();
                serde_json::json!({
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {"entries": entries, "latestLedger": 100},
                })
            } else {
                serde_json::json!({
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "error": {"code": -32601, "message": "method not found"},
                })
            };

        ResponseTemplate::new(200)
            .set_body_json(payload)
            .insert_header("content-type", "application/json")
    }
}

/// Answers with a fixed `result` that carries the hash of the submitted
/// transaction.
///
/// The wallet compares the hash of the endpoint with its own and treats a
/// different one as an unknown outcome. A fixed hash fits one transaction alone.
///
/// For `sendTransaction`, the hash is computed from the envelope in the request.
/// For `getTransaction`, it is the requested hash. It replaces the fields `hash`
/// and `txHash` only where `result` has them. Other methods get `result`
/// unchanged. A `sendTransaction` request without a valid envelope panics in the
/// mock server.
#[cfg(feature = "test-helpers")]
pub struct SubmissionEchoResponder {
    result: Arc<serde_json::Value>,
    passphrase: String,
}

#[cfg(feature = "test-helpers")]
impl SubmissionEchoResponder {
    /// Creates a responder for transactions of the network `passphrase`.
    #[must_use]
    pub fn new(result: serde_json::Value, passphrase: impl Into<String>) -> Self {
        Self {
            result: Arc::new(result),
            passphrase: passphrase.into(),
        }
    }
}

#[cfg(feature = "test-helpers")]
#[async_trait]
impl Respond for SubmissionEchoResponder {
    fn respond(&self, request: &Request) -> ResponseTemplate {
        let body = serde_json::from_slice::<serde_json::Value>(&request.body)
            .unwrap_or_else(|_| serde_json::json!({}));
        let req_id = body
            .get("id")
            .cloned()
            .unwrap_or_else(|| serde_json::json!(1));
        let method = body
            .get("method")
            .and_then(serde_json::Value::as_str)
            .unwrap_or_default();

        let hash = match method {
            "sendTransaction" => Some(crate::signed_envelope::send_transaction_hash_hex(
                &body,
                &self.passphrase,
            )),
            "getTransaction" => body
                .get("params")
                .and_then(|p| p.get("hash"))
                .and_then(serde_json::Value::as_str)
                .map(ToOwned::to_owned),
            _ => None,
        };

        let mut result = (*self.result).clone();
        if let (Some(hash), Some(object)) = (hash, result.as_object_mut()) {
            for field in ["hash", "txHash"] {
                if object.contains_key(field) {
                    object.insert(field.to_owned(), serde_json::Value::String(hash.clone()));
                }
            }
        }

        ResponseTemplate::new(200)
            .set_body_json(serde_json::json!({
                "jsonrpc": "2.0",
                "id": req_id,
                "result": result,
            }))
            .insert_header("content-type", "application/json")
    }
}

#[cfg(test)]
pub(crate) mod tests {
    #![allow(
        clippy::unwrap_used,
        clippy::expect_used,
        reason = "test-only; panics acceptable in unit tests"
    )]
    use super::*;
    use wiremock::matchers::method;
    use wiremock::{Mock, MockServer};

    #[tokio::test]
    async fn echoes_request_id_and_wraps_result() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .respond_with(EchoIdResponder::new(serde_json::json!({"ok": true})))
            .mount(&server)
            .await;

        let resp: serde_json::Value = reqwest::Client::new()
            .post(server.uri())
            .json(&serde_json::json!({"jsonrpc": "2.0", "id": 42, "method": "x"}))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();

        assert_eq!(resp["jsonrpc"], "2.0");
        assert_eq!(resp["id"], 42);
        assert_eq!(resp["result"]["ok"], true);
    }

    pub(crate) async fn post(server: &MockServer, body: serde_json::Value) -> serde_json::Value {
        reqwest::Client::new()
            .post(server.uri())
            .json(&body)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap()
    }

    #[tokio::test]
    async fn keyed_responder_answers_only_requested_registered_keys_in_order() {
        let server = MockServer::start().await;
        let responder = KeyedLedgerEntriesResponder::new()
            .with_entry(serde_json::json!({"key": "AAAA", "xdr": "one"}))
            .with_entry(serde_json::json!({"key": "BBBB", "xdr": "two"}));
        Mock::given(method("POST"))
            .respond_with(responder)
            .mount(&server)
            .await;

        let resp = post(
            &server,
            serde_json::json!({
                "jsonrpc": "2.0", "id": 7, "method": "getLedgerEntries",
                "params": {"keys": ["BBBB", "CCCC", "AAAA"]}
            }),
        )
        .await;
        assert_eq!(resp["id"], 7);
        let entries = resp["result"]["entries"].as_array().unwrap();
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0]["xdr"], "two");
        assert_eq!(entries[1]["xdr"], "one");

        let absent = post(
            &server,
            serde_json::json!({
                "jsonrpc": "2.0", "id": 8, "method": "getLedgerEntries",
                "params": {"keys": ["CCCC"]}
            }),
        )
        .await;
        assert_eq!(absent["result"]["entries"], serde_json::json!([]));
    }

    #[tokio::test]
    async fn keyed_responder_serves_an_entry_under_a_different_requested_key() {
        let server = MockServer::start().await;
        let responder = KeyedLedgerEntriesResponder::new()
            .with_entry_for_key("REQ", serde_json::json!({"key": "OTHER", "xdr": "x"}));
        Mock::given(method("POST"))
            .respond_with(responder)
            .mount(&server)
            .await;

        let resp = post(
            &server,
            serde_json::json!({
                "jsonrpc": "2.0", "id": 1, "method": "getLedgerEntries",
                "params": {"keys": ["REQ"]}
            }),
        )
        .await;
        assert_eq!(resp["result"]["entries"][0]["key"], "OTHER");
    }

    #[tokio::test]
    async fn keyed_responder_rejects_other_methods() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .respond_with(KeyedLedgerEntriesResponder::new())
            .mount(&server)
            .await;

        let resp = post(
            &server,
            serde_json::json!({"jsonrpc": "2.0", "id": 3, "method": "getLatestLedger"}),
        )
        .await;
        assert_eq!(resp["id"], 3);
        assert_eq!(resp["error"]["code"], -32601);
        assert!(resp.get("result").is_none());
    }

    #[tokio::test]
    async fn defaults_id_to_one_when_absent() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .respond_with(EchoIdResponder::new(serde_json::json!("payload")))
            .mount(&server)
            .await;

        let resp: serde_json::Value = reqwest::Client::new()
            .post(server.uri())
            .json(&serde_json::json!({"jsonrpc": "2.0", "method": "x"}))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();

        assert_eq!(resp["id"], 1);
        assert_eq!(resp["result"], "payload");
    }
}
