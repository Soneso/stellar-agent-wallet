//! A loopback Stellar RPC for the classic verbs: it answers the reads, the
//! send, and the confirmation for the ledger entries it holds, quotes one
//! inclusion fee in every fee-statistics percentile, and counts the sends.
//!
//! It answers the readiness reads `getHealth` and `getLedgers` as a healthy
//! endpoint whose latest ledger closed at the time of the request, unless
//! [`ClassicLedger::closed_at`] fixes that time.
//!
//! Every server it starts shares its entries and its send counter, so a
//! primary and an oracle served from one ledger read the same state and
//! their sends add up. A method outside the classic verbs' set panics the
//! responder, so a test never passes on an RPC call it did not expect.

#![allow(
    clippy::unwrap_used,
    clippy::panic,
    reason = "test fixture; panics and unwraps are acceptable"
)]

use std::sync::{Arc, Mutex};

use serde_json::{Value, json};
use stellar_agent_test_support::signed_envelope::{
    TESTNET_PASSPHRASE, get_network_result, send_transaction_hash_hex,
};

use wiremock::matchers::method;
use wiremock::{Mock, MockServer, Request, Respond, ResponseTemplate};

/// The host clock in Unix seconds.
pub fn now_unix() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

fn readiness_result_at(rpc_method: &str, latest_ledger: u32, close_secs: u64) -> Option<Value> {
    match rpc_method {
        "getHealth" => Some(json!({
            "status": "healthy", "latestLedger": latest_ledger, "oldestLedger": 1,
            "ledgerRetentionWindow": latest_ledger.saturating_sub(1)
        })),
        "getLedgers" => Some(json!({
            "latestLedger": latest_ledger, "oldestLedger": 1,
            "latestLedgerCloseTime": close_secs.to_string(),
            "oldestLedgerCloseTime": 1, "cursor": latest_ledger.to_string(), "ledgers": []
        })),
        _ => None,
    }
}

/// The answer of a healthy, current endpoint to the readiness read
/// `rpc_method`: `getHealth` reports latest ledger 2000, and `getLedgers`
/// reports that ledger closed at the time of the request. `None` for any
/// other method.
pub fn readiness_result(rpc_method: &str) -> Option<Value> {
    readiness_result_at(rpc_method, 2000, now_unix())
}

/// The native balance of every account the ledger funds: 10 000 XLM.
pub(crate) use crate::classic_rows::ACCOUNT_BALANCE;

/// The inclusion fee a new ledger quotes, in stroops.
const DEFAULT_INCLUSION_FEE: u32 = 100;

/// A testnet ledger of funded accounts and extra entries.
#[derive(Clone)]
pub struct ClassicLedger {
    entries: Arc<Vec<(String, String)>>,
    inclusion_fee: u32,
    close_secs: Option<u64>,
    sends: Arc<Mutex<usize>>,
}

impl ClassicLedger {
    /// `accounts` funded with [`ACCOUNT_BALANCE`], each signed by its own
    /// master key, plus the `extra` `(key, entry)` pairs, quoting a
    /// 100-stroop inclusion fee.
    pub fn new(accounts: &[&str], extra: &[(String, String)]) -> Self {
        let mut entries = crate::classic_rows::funded_entries(accounts);
        entries.extend(extra.iter().cloned());
        Self {
            entries: Arc::new(entries),
            inclusion_fee: DEFAULT_INCLUSION_FEE,
            close_secs: None,
            sends: Arc::new(Mutex::new(0)),
        }
    }

    /// The same ledger quoting `stroops` as the inclusion fee in every
    /// percentile, so `--fee auto` builds one operation at `stroops`.
    pub fn with_inclusion_fee(mut self, stroops: u32) -> Self {
        self.inclusion_fee = stroops;
        self
    }

    /// The same ledger, closed at `close_secs` in every readiness answer.
    pub fn closed_at(mut self, close_secs: u64) -> Self {
        self.close_secs = Some(close_secs);
        self
    }

    /// Starts a server answering every POST from this ledger.
    pub async fn serve(&self) -> MockServer {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .respond_with(self.clone())
            .mount(&server)
            .await;
        server
    }

    /// The number of `sendTransaction` calls every server of this ledger
    /// answered.
    pub fn sends(&self) -> usize {
        *self.sends.lock().unwrap()
    }

    /// The `getFeeStats` distribution quoting the inclusion fee everywhere.
    fn fee_distribution(&self) -> Value {
        let fee = self.inclusion_fee.to_string();
        json!({
            "max": fee, "min": fee, "mode": fee, "p10": fee, "p20": fee,
            "p30": fee, "p40": fee, "p50": fee, "p60": fee, "p70": fee,
            "p80": fee, "p90": fee, "p95": fee, "p99": fee,
            "transactionCount": "10", "ledgerCount": 5
        })
    }
}

impl Respond for ClassicLedger {
    fn respond(&self, request: &Request) -> ResponseTemplate {
        let body: Value = serde_json::from_slice(&request.body).unwrap();
        let result = match body["method"].as_str().unwrap() {
            "getNetwork" => get_network_result(TESTNET_PASSPHRASE),
            "getLedgerEntries" => {
                let keys: Vec<&str> = body["params"]["keys"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .filter_map(Value::as_str)
                    .collect();
                let entries: Vec<Value> = self
                    .entries
                    .iter()
                    .filter(|(key, _)| keys.contains(&key.as_str()))
                    .map(
                        |(key, xdr)| json!({"key": key, "xdr": xdr, "lastModifiedLedgerSeq": 1000}),
                    )
                    .collect();
                json!({"entries": entries, "latestLedger": 1001})
            }
            "getFeeStats" => {
                let fees = self.fee_distribution();
                json!({
                    "sorobanInclusionFee": fees, "inclusionFee": fees, "latestLedger": 1001
                })
            }
            "sendTransaction" => {
                *self.sends.lock().unwrap() += 1;
                json!({
                    "hash": send_transaction_hash_hex(&body, TESTNET_PASSPHRASE),
                    "status": "PENDING", "latestLedger": 1001,
                    "latestLedgerCloseTime": "1700000000"
                })
            }
            "getTransaction" => json!({
                "status": "SUCCESS", "txHash": body["params"]["hash"], "ledger": 1005,
                "createdAt": "1700000005", "latestLedger": 1006, "oldestLedger": 1
            }),
            readiness @ ("getHealth" | "getLedgers") => {
                readiness_result_at(readiness, 1001, self.close_secs.unwrap_or_else(now_unix))
                    .unwrap()
            }
            other => panic!("unexpected RPC method {other}"),
        };
        ResponseTemplate::new(200)
            .set_body_json(json!({"jsonrpc": "2.0", "id": body["id"], "result": result}))
    }
}
