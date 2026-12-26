//! Envelope-shape regression guards for the RPC-dependent SEP-48/SEP-47 arms.
//!
//! `stellar_sep48_preview_invocation` and `stellar_sep47_discover` both call
//! into `stellar-agent-sep48`'s RPC fetch path
//! (`fetch_contract_spec`/`discover_claimed_seps`, which share the same
//! resolve-then-fetch-code `getLedgerEntries` flow). These tests serve that
//! RPC through a keyed responder, each entry under its real ledger key, to
//! force each documented business-error arm and assert the full envelope
//! shape (`ok:false`, the documented wire code, a non-empty `request_id`,
//! `is_error == Some(true)`), mirroring the offline RPC-path coverage at the
//! `stellar-agent-sep48` crate level in `spec_rpc_coverage.rs`.
//!
//! The SEP-48 spec cache is process-global and keyed by Wasm hash, so a spec
//! cached by one test would be observed by any other test in this binary
//! that fetches code with the same hash. Every test that fetches code
//! therefore appends a custom section carrying its own seed string to the
//! fixture Wasm, which gives it code with a hash no other test uses. Seeds
//! carry a `sep48_sep47_envelope_shape/` prefix so they are also distinct
//! from the seeds in the sep48 crate's own tests.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "test-only; panics and unwraps acceptable in integration tests"
)]

use stellar_agent_core::profile::schema::Profile;
use stellar_agent_mcp::server::{Sep47DiscoverArgs, Sep48PreviewInvocationArgs, WalletServer};
use stellar_agent_test_support::rpc_credential::{
    answer_with_status, assert_hides_endpoint_and_credential,
};
use stellar_agent_test_support::{KeyedLedgerEntriesResponder, xdr_fixtures};

// The SEP-41 token fixture Wasm, committed for `stellar-agent-sep48`'s own
// offline RPC-path coverage; has a valid `contractspecv0` section with an
// `approve` function.
const WASM_BYTES: &[u8] =
    include_bytes!("../../../stellar-agent-sep48/tests/fixtures/sep41_token.wasm");

/// A valid contract C-strkey seeded by `seed`.
fn contract_strkey(seed: u8) -> String {
    stellar_strkey::Contract([seed; 32])
        .to_string()
        .as_str()
        .to_owned()
}

fn sha256(data: &[u8]) -> [u8; 32] {
    use sha2::{Digest, Sha256};
    Sha256::digest(data).into()
}

/// Returns `wasm` with a trailing custom section carrying `seed`, so the
/// result has a hash unique to `seed` and parses to the same spec.
fn seeded(wasm: &[u8], seed: &str) -> Vec<u8> {
    let name = b"test_seed";
    let data = format!("sep48_sep47_envelope_shape/{seed}");
    let body_len = 1 + name.len() + data.len();
    assert!(
        body_len < 0x80,
        "seed section must fit one-byte LEB128 sizes"
    );
    let mut out = wasm.to_vec();
    out.push(0x00);
    out.push(u8::try_from(body_len).unwrap());
    out.push(u8::try_from(name.len()).unwrap());
    out.extend_from_slice(name);
    out.extend_from_slice(data.as_bytes());
    out
}

fn testnet_profile_with_rpc(rpc_url: &str) -> Profile {
    let mut p = Profile::builder_testnet("svc", "acct", "n-svc", "n-acct")
        .with_noop_engine()
        .build();
    p.rpc_url = rpc_url.to_owned();
    p
}

// ─────────────────────────────────────────────────────────────────────────────
// sep48.spec_fetch_failed
// ─────────────────────────────────────────────────────────────────────────────

/// `stellar_sep48_preview_invocation` returns the full business-error envelope
/// with wire code `sep48.spec_fetch_failed` when the endpoint returns no
/// instance entry for the contract, the cheapest honest way to force
/// `fetch_contract_spec`'s RPC-fetch failure without a live network.
#[tokio::test]
#[serial_test::serial]
async fn preview_invocation_empty_instance_entries_returns_spec_fetch_failed_envelope() {
    let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
    let _storage_home =
        stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
    let contract = contract_strkey(20);
    let mock_server = KeyedLedgerEntriesResponder::new().serve().await;

    let profile = testnet_profile_with_rpc(&mock_server.uri());
    let server = WalletServer::new(profile).expect("WalletServer::new");

    let args = Sep48PreviewInvocationArgs {
        transaction_xdr: None,
        contract_id: Some(contract),
        function: Some("approve".to_owned()),
        chain_id: "stellar:testnet".to_owned(),
    };
    let result = server
        .call_stellar_sep48_preview_invocation(args)
        .await
        .expect("handler must return a business-error result, not a protocol error");

    let (code, _message, _text) = crate::common::assert_business_envelope(&result);
    assert_eq!(
        code, "sep48.spec_fetch_failed",
        "an empty instance-entries RPC response must surface sep48.spec_fetch_failed"
    );
}

// ─────────────────────────────────────────────────────────────────────────────
// sep48.render_failed
// ─────────────────────────────────────────────────────────────────────────────

/// `stellar_sep48_preview_invocation` returns the full business-error envelope
/// with wire code `sep48.render_failed` when the spec fetch succeeds but the
/// requested function is absent from the contract's spec.
#[tokio::test]
#[serial_test::serial]
async fn preview_invocation_unknown_function_returns_render_failed_envelope() {
    let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
    let _storage_home =
        stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
    let contract = contract_strkey(21);
    let wasm = seeded(WASM_BYTES, "unknown_function");
    let wasm_hash = sha256(&wasm);

    let mock_server = KeyedLedgerEntriesResponder::new()
        .with_entry(xdr_fixtures::ledger_entry_from_response_json(
            &xdr_fixtures::contract_instance_ledger_entries_json(&contract, wasm_hash),
        ))
        .with_entry(xdr_fixtures::ledger_entry_from_response_json(
            &xdr_fixtures::contract_code_ledger_entries_json(wasm_hash, &wasm),
        ))
        .serve()
        .await;

    let profile = testnet_profile_with_rpc(&mock_server.uri());
    let server = WalletServer::new(profile).expect("WalletServer::new");

    let args = Sep48PreviewInvocationArgs {
        transaction_xdr: None,
        contract_id: Some(contract),
        // The SEP-41 fixture's spec has no such function.
        function: Some("this_function_does_not_exist".to_owned()),
        chain_id: "stellar:testnet".to_owned(),
    };
    let result = server
        .call_stellar_sep48_preview_invocation(args)
        .await
        .expect("handler must return a business-error result, not a protocol error");

    let (code, _message, _text) = crate::common::assert_business_envelope(&result);
    assert_eq!(
        code, "sep48.render_failed",
        "a successfully-fetched spec with an unknown function name must surface \
         sep48.render_failed"
    );
}

// ─────────────────────────────────────────────────────────────────────────────
// sep47.discovery_failed
// ─────────────────────────────────────────────────────────────────────────────

/// `stellar_sep47_discover` returns the full business-error envelope with wire
/// code `sep47.discovery_failed` when the endpoint returns no instance entry.
/// `discover_claimed_seps` resolves the Wasm hash through the same step as
/// `fetch_contract_spec`, so the identical empty responder forces the same
/// underlying `Sep48Error::RpcFetchFailure`.
#[tokio::test]
#[serial_test::serial]
async fn discover_empty_instance_entries_returns_discovery_failed_envelope() {
    let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
    let _storage_home =
        stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
    let contract = contract_strkey(22);
    let mock_server = KeyedLedgerEntriesResponder::new().serve().await;

    let profile = testnet_profile_with_rpc(&mock_server.uri());
    let server = WalletServer::new(profile).expect("WalletServer::new");

    let args = Sep47DiscoverArgs {
        contract_id: contract,
        chain_id: "stellar:testnet".to_owned(),
    };
    let result = server
        .call_stellar_sep47_discover(args)
        .await
        .expect("handler must return a business-error result, not a protocol error");

    let (code, _message, _text) = crate::common::assert_business_envelope(&result);
    assert_eq!(
        code, "sep47.discovery_failed",
        "an empty instance-entries RPC response must surface sep47.discovery_failed"
    );
}

// ─────────────────────────────────────────────────────────────────────────────
// The RPC credential of the profile
// ─────────────────────────────────────────────────────────────────────────────

/// Calls both tools for `contract` and returns each answer with its tool.
async fn call_both(
    server: &WalletServer,
    contract: &str,
) -> [(
    &'static str,
    Result<rmcp::model::CallToolResult, rmcp::ErrorData>,
); 2] {
    [
        (
            "stellar_sep47_discover",
            server
                .call_stellar_sep47_discover(Sep47DiscoverArgs {
                    contract_id: contract.to_owned(),
                    chain_id: "stellar:testnet".to_owned(),
                })
                .await,
        ),
        (
            "stellar_sep48_preview_invocation",
            server
                .call_stellar_sep48_preview_invocation(Sep48PreviewInvocationArgs {
                    transaction_xdr: None,
                    contract_id: Some(contract.to_owned()),
                    // Mode B passes no arguments, and `decimals` takes none.
                    function: Some("decimals".to_owned()),
                    chain_id: "stellar:testnet".to_owned(),
                })
                .await,
        ),
    ]
}

/// Both tools read a contract from an endpoint that answers HTTP 401 to a
/// request without the credential, and every request carries it.
#[tokio::test]
#[serial_test::serial]
async fn both_tools_send_the_primary_credential() {
    let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
    let _storage_home =
        stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
    stellar_agent_test_support::keyring_mock::install().expect("mock keyring");
    let contract = contract_strkey(23);
    let wasm = seeded(WASM_BYTES, "primary_credential");
    let wasm_hash = sha256(&wasm);
    let endpoint = KeyedLedgerEntriesResponder::new()
        .with_entry(xdr_fixtures::ledger_entry_from_response_json(
            &xdr_fixtures::contract_instance_ledger_entries_json(&contract, wasm_hash),
        ))
        .with_entry(xdr_fixtures::ledger_entry_from_response_json(
            &xdr_fixtures::contract_code_ledger_entries_json(wasm_hash, &wasm),
        ))
        .serve()
        .await;
    stellar_agent_test_support::rpc_credential::require_rpc_credential(&endpoint).await;
    let mut profile = testnet_profile_with_rpc(&endpoint.uri());
    crate::common::bind_rpc_credential(
        &mut profile,
        stellar_agent_core::profile::schema::ProviderRole::Primary,
        true,
    );
    let server = WalletServer::new(profile).expect("WalletServer::new");

    for (tool, answer) in call_both(&server, &contract).await {
        let answer = answer.unwrap_or_else(|error| panic!("{tool}: {error}"));
        assert_ne!(answer.is_error, Some(true), "{tool}: {answer:?}");
    }
    let trace = crate::common::credential_trace(&endpoint).await;
    assert!(!trace.is_empty());
    assert!(trace.iter().all(|(_, keyed)| *keyed), "{trace:?}");
}

/// Without a usable client both tools answer the fault and send no request.
#[tokio::test]
#[serial_test::serial]
async fn both_tools_report_a_primary_client_fault() {
    let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
    let _storage_home =
        stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
    for fault in crate::common::PrimaryClientFault::ALL {
        stellar_agent_test_support::keyring_mock::install().expect("mock keyring");
        let endpoint = KeyedLedgerEntriesResponder::new().serve().await;
        let mut profile = testnet_profile_with_rpc(&endpoint.uri());
        fault.apply(&mut profile);
        let server = WalletServer::new(profile).expect("WalletServer::new");
        for (tool, answer) in call_both(&server, &contract_strkey(24)).await {
            fault.assert_answer(tool, answer);
        }
        assert!(crate::common::received_methods(&endpoint).await.is_empty());
    }
}

/// An endpoint that refuses the configured credential gives its own code from
/// both tools, and the text names no endpoint and no key. HTTP 500 keeps the
/// code of the tool.
#[tokio::test]
#[serial_test::serial]
async fn both_tools_report_a_refused_credential() {
    let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
    let _storage_home =
        stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
    stellar_agent_test_support::keyring_mock::install().expect("mock keyring");
    let endpoint = KeyedLedgerEntriesResponder::new().serve().await;
    let mut profile = testnet_profile_with_rpc(&endpoint.uri());
    crate::common::bind_rpc_credential(
        &mut profile,
        stellar_agent_core::profile::schema::ProviderRole::Primary,
        true,
    );
    let server = WalletServer::new(profile).expect("WalletServer::new");

    const REFUSED: [&str; 2] = ["network.rpc_credential_refused"; 2];
    for (status, codes) in [
        (401, REFUSED),
        (403, REFUSED),
        (500, ["sep47.discovery_failed", "sep48.spec_fetch_failed"]),
    ] {
        let _answer = answer_with_status(
            &endpoint,
            serde_json::json!({"method": "getLedgerEntries"}),
            status,
        )
        .await;
        for ((tool, answer), expected) in call_both(&server, &contract_strkey(25))
            .await
            .into_iter()
            .zip(codes)
        {
            let answer = answer.unwrap_or_else(|error| panic!("{tool}: {error}"));
            let (code, _, text) = crate::common::assert_business_envelope(&answer);
            assert_eq!(code, expected, "{tool} {status}: {text}");
            if status != 500 {
                assert_hides_endpoint_and_credential(&text, &endpoint);
            }
        }
    }
    let trace = crate::common::credential_trace(&endpoint).await;
    assert_eq!(trace.len(), 6);
    assert!(trace.iter().all(|(_, keyed)| *keyed), "{trace:?}");
}
