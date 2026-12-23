//! Inputs and observations shared by the process and in-process classic rows.
#![allow(clippy::unwrap_used, clippy::panic, reason = "test assertions")]
use serde_json::Value;
use stellar_agent_mcp::server::WalletServer;
use stellar_agent_test_support::xdr_fixtures::{
    account_entry_xdr, account_ledger_key_xdr, data_ledger_key_xdr, trustline_ledger_key_xdr,
};
use wiremock::MockServer;
pub(crate) async fn rpc_requests(rpc: &MockServer) -> Vec<Value> {
    rpc.received_requests()
        .await
        .unwrap()
        .iter()
        .map(|request| serde_json::from_slice(&request.body).unwrap())
        .collect()
}

pub(crate) fn sent_envelopes(requests: &[Value]) -> impl Iterator<Item = &str> {
    requests
        .iter()
        .filter(|request| request["method"] == "sendTransaction")
        .map(|request| request["params"]["transaction"].as_str().unwrap())
}

pub(crate) fn request_log(
    requests: &[Value],
    signer: &str,
    destination: &str,
    new_account: &str,
    issuer: &str,
    balance: &str,
) -> Vec<String> {
    let names = [
        ("source", account_ledger_key_xdr(signer)),
        ("destination", account_ledger_key_xdr(destination)),
        (
            "destination memo_required",
            data_ledger_key_xdr(destination, "config.memo_required"),
        ),
        ("new account", account_ledger_key_xdr(new_account)),
        ("issuer", account_ledger_key_xdr(issuer)),
        ("balance", balance.to_owned()),
        (
            "trustline",
            trustline_ledger_key_xdr(signer, "USDC", issuer),
        ),
    ];
    requests
        .iter()
        .map(|request| {
            let method = request["method"].as_str().unwrap();
            if method != "getLedgerEntries" {
                return method.to_owned();
            }
            let keys: Vec<&str> = request["params"]["keys"]
                .as_array()
                .unwrap()
                .iter()
                .map(|key| {
                    let key = key.as_str().unwrap();
                    names
                        .iter()
                        .find(|(_, known)| known == key)
                        .map_or(key, |(name, _)| name)
                })
                .collect();
            format!("{method}: {}", keys.join(", "))
        })
        .collect()
}
pub(crate) fn audit_rows(profile: &stellar_agent_core::profile::schema::Profile) -> Vec<Value> {
    std::fs::read_to_string(&profile.audit_log_path)
        .unwrap_or_default()
        .lines()
        .filter(|line| !line.trim().is_empty())
        .map(|line| serde_json::from_str::<Value>(line).unwrap())
        .collect()
}
/// The JSON envelope a tool result carries as the text of its first content
/// item.
pub(crate) fn result_json(result: &impl serde::Serialize) -> Value {
    let wire = serde_json::to_value(result).unwrap();
    serde_json::from_str(wire["content"][0]["text"].as_str().unwrap()).unwrap()
}

fn from<T: serde::de::DeserializeOwned>(value: &Value) -> T {
    serde_json::from_value(value.clone()).unwrap()
}

pub(crate) async fn prepare(server: &WalletServer, tool: &str, args: &Value) -> Value {
    result_json(
        &match tool {
            "stellar_pay" => server.call_stellar_pay(from(args)).await,
            "stellar_create_account" => server.call_stellar_create_account(from(args)).await,
            "stellar_claim" => server.call_stellar_claim(from(args)).await,
            "stellar_trustline" => server.call_stellar_trustline(from(args)).await,
            other => panic!("{other} has no commit handler"),
        }
        .unwrap(),
    )
}
pub(crate) fn commit_args(mut args: Value, data: &Value) -> Value {
    for field in ["nonce", "expires_at_unix_ms", "envelope_xdr"] {
        args[field] = data[field].clone();
    }
    args
}
/// Commits the prepared classic MCP `tool` on `server`.
pub(crate) async fn commit_prepared(server: &WalletServer, tool: &str, commit: Value) -> Value {
    result_json(
        &match tool {
            "stellar_pay" => server.call_stellar_pay_commit(from(&commit)).await,
            "stellar_create_account" => {
                server
                    .call_stellar_create_account_commit(from(&commit))
                    .await
            }
            "stellar_claim" => server.call_stellar_claim_commit(from(&commit)).await,
            _ => server.call_stellar_trustline_commit(from(&commit)).await,
        }
        .unwrap(),
    )
}

pub(crate) const ACCOUNT_BALANCE: i64 = 100_000_000_000;
pub(crate) fn funded_entries(accounts: &[&str]) -> Vec<(String, String)> {
    accounts
        .iter()
        .map(|account| {
            (
                account_ledger_key_xdr(account),
                account_entry_xdr(account, ACCOUNT_BALANCE, 0),
            )
        })
        .collect()
}
use stellar_xdr::{AccountId, PublicKey, Uint256};
pub(crate) fn key_bytes(g: &str) -> Uint256 {
    Uint256(
        stellar_strkey::ed25519::PublicKey::from_string(g)
            .unwrap()
            .0,
    )
}

pub(crate) fn account_id(g: &str) -> AccountId {
    AccountId(PublicKey::PublicKeyTypeEd25519(key_bytes(g)))
}
