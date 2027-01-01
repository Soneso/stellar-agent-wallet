//! What each commit tool records when its submission does not confirm.
//!
//! The record-before-send mechanism is one seam, but every commit tool builds
//! its own recorder and reports its own refusal. These pins run each tool
//! against an endpoint that accepts the send and never confirms it, and assert
//! the three records that make a timeout reconcilable: the receipt, the pending
//! audit row with no settled row beside it, and the full transaction hash on
//! the response.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "integration test; panics and unwraps are acceptable"
)]

use serial_test::serial;
use stellar_agent_claimable::id::BalanceId;
use stellar_agent_core::profile::receipt::{ReceiptStatus, ReceiptStore};
use stellar_agent_core::profile::schema::Profile;
use stellar_agent_mcp::server::{
    Sep43SignAndSubmitTransactionArgs, StellarClaimArgs, StellarClaimCommitArgs,
    StellarCreateAccountArgs, StellarCreateAccountCommitArgs, StellarTransactionStatusArgs,
    StellarTrustlineArgs, StellarTrustlineCommitArgs, WalletServer,
};
use stellar_agent_test_support::keyring_mock;
use stellar_agent_test_support::xdr_fixtures::{
    account_entry_xdr_with_seq, account_ledger_key_xdr,
};
use wiremock::matchers::method;
use wiremock::{Mock, MockServer};

const SOURCE_BALANCE_STROOPS: i64 = 500_000_000_000;
/// The issuer the trustline verb resolves `USDC` to on testnet. Its ledger
/// entry has to be answerable: the clawback gate is fail-closed on the issuer's
/// flags.
const USDC_TESTNET_ISSUER: &str = "GBBD47IF6LWK7P7MDEVSCWR7DPUWV3NY3DTQEVFL4NAT4AQH3ZLLFLA5";
const SOURCE_SEQ: i64 = 42;

fn gstrkey_for_seed(seed: [u8; 32]) -> String {
    let signing_key = ed25519_dalek::SigningKey::from_bytes(&seed);
    stellar_strkey::ed25519::PublicKey(signing_key.verifying_key().to_bytes())
        .to_string()
        .to_string()
}

fn sstrkey_for_seed(seed: [u8; 32]) -> String {
    stellar_strkey::ed25519::PrivateKey(seed)
        .as_unredacted()
        .to_string()
        .to_string()
}

fn install_test_nonce_key() {
    use base64::Engine as _;
    let nonce_key_b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode([7u8; 32]);
    keyring_core::Entry::new("n-svc", "n-acct")
        .expect("Entry::new for nonce key")
        .set_password(&nonce_key_b64)
        .expect("set_password for nonce key");
}

fn call_result_json(result: &rmcp::model::CallToolResult) -> serde_json::Value {
    let text = result
        .content
        .first()
        .and_then(|content| content.as_text())
        .map(|t| t.text.clone())
        .expect("result must carry text content");
    serde_json::from_str(&text).expect("result content must be JSON")
}

fn test_balance_id() -> BalanceId {
    BalanceId::parse(&"ab".repeat(32)).expect("valid 64-hex balance id")
}

fn claim_key_xdr(id: &BalanceId) -> String {
    use stellar_xdr::{
        ClaimableBalanceId, Hash, LedgerKey, LedgerKeyClaimableBalance, Limits, WriteXdr,
    };
    LedgerKey::ClaimableBalance(LedgerKeyClaimableBalance {
        balance_id: ClaimableBalanceId::ClaimableBalanceIdTypeV0(Hash(id.hash())),
    })
    .to_xdr_base64(Limits::none())
    .expect("claimable-balance key XDR encode")
}

fn claim_entry_xdr(id: &BalanceId, claimant_g: &str, amount: i64) -> String {
    use stellar_xdr::{
        AccountId, Asset, ClaimPredicate, ClaimableBalanceEntry, ClaimableBalanceEntryExt,
        ClaimableBalanceId, Claimant, ClaimantV0, Hash, LedgerEntryData, Limits, PublicKey,
        Uint256, VecM, WriteXdr,
    };
    let pk = stellar_strkey::ed25519::PublicKey::from_string(claimant_g).expect("valid G-strkey");
    let entry = ClaimableBalanceEntry {
        balance_id: ClaimableBalanceId::ClaimableBalanceIdTypeV0(Hash(id.hash())),
        claimants: VecM::try_from(vec![Claimant::ClaimantTypeV0(ClaimantV0 {
            destination: AccountId(PublicKey::PublicKeyTypeEd25519(Uint256(pk.0))),
            predicate: ClaimPredicate::Unconditional,
        })])
        .expect("single-claimant vec"),
        asset: Asset::Native,
        amount,
        ext: ClaimableBalanceEntryExt::V0,
    };
    LedgerEntryData::ClaimableBalance(entry)
        .to_xdr_base64(Limits::none())
        .expect("claimable-balance entry XDR encode")
}

/// Seeds the signer key and returns a profile whose submissions time out.
fn seeded_timeout_profile(mock_uri: &str, account: &str, seed: [u8; 32]) -> Profile {
    keyring_core::Entry::new("svc", account)
        .expect("Entry::new")
        .set_password(&sstrkey_for_seed(seed))
        .expect("set_password");
    crate::common::store_signer_identity("svc", account, seed);
    crate::common::timeout_profile(mock_uri, account)
}

/// [`seeded_timeout_profile`] with its server and the source G-strkey.
fn timeout_server(
    mock_uri: &str,
    account: &str,
    seed: [u8; 32],
) -> (Profile, WalletServer, String) {
    let profile = seeded_timeout_profile(mock_uri, account, seed);
    let server = WalletServer::new(profile.clone()).expect("WalletServer::new");
    (profile, server, gstrkey_for_seed(seed))
}

/// Asserts the three records a timed-out commit leaves, and returns
/// `(tx_hash, envelope_hash)`.
fn assert_timeout_records(
    profile: &Profile,
    profile_name: &str,
    result: &rmcp::model::CallToolResult,
) -> (String, String) {
    let json = call_result_json(result);
    assert_eq!(
        json["error"]["code"], "submission.tx_timeout",
        "an accepted-but-unconfirmed submission reports a timeout: {json}"
    );
    let details = &json["error"]["details"];
    let tx_hash = details["tx_hash"]
        .as_str()
        .unwrap_or_else(|| panic!("the timeout carries the transaction hash: {json}"))
        .to_owned();
    assert_eq!(tx_hash.len(), 64, "the full hash travels as data: {json}");
    let envelope_hash = details["envelope_hash"]
        .as_str()
        .unwrap_or_else(|| panic!("the timeout carries the envelope hash: {json}"))
        .to_owned();
    assert_eq!(details["outcome"], "unknown");
    assert!(
        !json["error"]["message"]
            .as_str()
            .unwrap_or_default()
            .contains(&tx_hash),
        "the message stays redacted: {json}"
    );

    let rows = crate::common::audit_rows(profile);
    assert_eq!(
        crate::common::rows_of_kind(&rows, "value_action_pending").len(),
        1,
        "exactly one pending row is written before the send: {rows:?}"
    );
    assert!(
        crate::common::rows_of_kind(&rows, "value_action_submitted").is_empty(),
        "an unconfirmed submission writes no submitted row: {rows:?}"
    );

    let receipts = ReceiptStore::open(profile_name).expect("receipt store");
    let receipt = receipts
        .get(&envelope_hash)
        .expect("receipt store read")
        .expect("the submission is recorded");
    assert_eq!(receipt.status, ReceiptStatus::Pending);
    assert!(receipt.submitted, "the record says the bytes left");

    (tx_hash, envelope_hash)
}

// ─────────────────────────────────────────────────────────────────────────────
// stellar_claim_commit
// ─────────────────────────────────────────────────────────────────────────────

/// A timed-out claim leaves the record, and `stellar_transaction_status`
/// reconciles it once the chain has the transaction.
#[tokio::test]
#[serial]
async fn a_timed_out_claim_records_the_submission_and_reports_the_hash() {
    let _data_root = crate::common::isolated_data_root();
    keyring_mock::install().expect("mock keyring store init");
    install_test_nonce_key();

    let seed = [0x71_u8; 32];
    let claimant_g = gstrkey_for_seed(seed);
    let id = test_balance_id();
    let mock_server = MockServer::start().await;
    Mock::given(method("POST"))
        .respond_with(crate::common::TimeoutRpc::new(vec![
            (
                claim_key_xdr(&id),
                claim_entry_xdr(&id, &claimant_g, 5_000_000),
            ),
            (
                account_ledger_key_xdr(&claimant_g),
                account_entry_xdr_with_seq(&claimant_g, SOURCE_BALANCE_STROOPS, 0, SOURCE_SEQ),
            ),
        ]))
        .mount(&mock_server)
        .await;

    let (profile, server, _) = timeout_server(&mock_server.uri(), "acct-claim-record", seed);
    let profile_name = server.profile_name_for_approval();

    let sim = server
        .call_stellar_claim(StellarClaimArgs {
            classic_base: None,
            chain_id: "stellar:testnet".to_owned(),
            balance_id: "ab".repeat(32),
            source_account: Some(claimant_g.clone()),
            business_id: None,
        })
        .await
        .expect("simulate must not error");
    let sim_json = call_result_json(&sim);
    assert_ne!(
        sim.is_error,
        Some(true),
        "simulate must succeed: {sim_json}"
    );
    let data = sim_json.get("data").expect("simulate carries data");

    let commit = server
        .call_stellar_claim_commit(StellarClaimCommitArgs {
            chain_id: "stellar:testnet".to_owned(),
            balance_id: Some("ab".repeat(32)),
            source_account: Some(claimant_g),
            nonce: Some(data["nonce"].as_str().expect("nonce").to_owned()),
            expires_at_unix_ms: Some(data["expires_at_unix_ms"].as_u64().expect("expires")),
            envelope_xdr: Some(data["envelope_xdr"].as_str().expect("envelope").to_owned()),
            approval_nonce: None,
            business_id: None,
        })
        .await
        .expect("commit must not error");

    assert_timeout_records(&profile, &profile_name, &commit);
}

// ─────────────────────────────────────────────────────────────────────────────
// stellar_trustline_commit
// ─────────────────────────────────────────────────────────────────────────────

/// A timed-out trustline change leaves the record.
#[tokio::test]
#[serial]
async fn a_timed_out_trustline_records_the_submission_and_reports_the_hash() {
    let _data_root = crate::common::isolated_data_root();
    keyring_mock::install().expect("mock keyring store init");
    install_test_nonce_key();

    let seed = [0x72_u8; 32];
    let source_g = gstrkey_for_seed(seed);
    let mock_server = MockServer::start().await;
    Mock::given(method("POST"))
        .respond_with(crate::common::TimeoutRpc::new(vec![
            (
                account_ledger_key_xdr(&source_g),
                account_entry_xdr_with_seq(&source_g, SOURCE_BALANCE_STROOPS, 0, SOURCE_SEQ),
            ),
            (
                account_ledger_key_xdr(USDC_TESTNET_ISSUER),
                account_entry_xdr_with_seq(USDC_TESTNET_ISSUER, SOURCE_BALANCE_STROOPS, 0, 1),
            ),
        ]))
        .mount(&mock_server)
        .await;

    let (profile, server, _) = timeout_server(&mock_server.uri(), "acct-trustline-record", seed);
    let profile_name = server.profile_name_for_approval();

    let simulate_args = StellarTrustlineArgs {
        chain_id: "stellar:testnet".to_owned(),
        from: source_g.clone(),
        asset: "USDC".to_owned(),
        limit_stroops: Some("1000000000".to_owned()),
        classic_base: None,
        business_id: None,
    };
    let sim = server
        .call_stellar_trustline(simulate_args.clone())
        .await
        .expect("simulate must not error");
    let sim_json = call_result_json(&sim);
    assert_ne!(
        sim.is_error,
        Some(true),
        "simulate must succeed: {sim_json}"
    );
    let data = sim_json.get("data").expect("simulate carries data");

    let commit = server
        .call_stellar_trustline_commit(StellarTrustlineCommitArgs {
            chain_id: simulate_args.chain_id.clone(),
            from: simulate_args.from.clone(),
            nonce: Some(data["nonce"].as_str().expect("nonce").to_owned()),
            expires_at_unix_ms: Some(data["expires_at_unix_ms"].as_u64().expect("expires")),
            envelope_xdr: Some(data["envelope_xdr"].as_str().expect("envelope").to_owned()),
            approval_nonce: None,
            business_id: None,
        })
        .await
        .expect("commit must not error");

    assert_timeout_records(&profile, &profile_name, &commit);
}

// ─────────────────────────────────────────────────────────────────────────────
// stellar_create_account_commit
// ─────────────────────────────────────────────────────────────────────────────

/// A timed-out account creation leaves the record, and
/// `stellar_transaction_status` addresses it by the reported hash.
#[tokio::test]
#[serial]
async fn a_timed_out_create_account_records_the_submission_and_reports_the_hash() {
    let _data_root = crate::common::isolated_data_root();
    keyring_mock::install().expect("mock keyring store init");
    install_test_nonce_key();

    let seed = [0x73_u8; 32];
    let source_g = gstrkey_for_seed(seed);
    let destination_g = gstrkey_for_seed([0x74_u8; 32]);
    let mock_server = MockServer::start().await;
    Mock::given(method("POST"))
        .respond_with(crate::common::TimeoutRpc::new(vec![(
            account_ledger_key_xdr(&source_g),
            account_entry_xdr_with_seq(&source_g, SOURCE_BALANCE_STROOPS, 0, SOURCE_SEQ),
        )]))
        .mount(&mock_server)
        .await;

    let (profile, server, _) = timeout_server(&mock_server.uri(), "acct-create-record", seed);
    let profile_name = server.profile_name_for_approval();

    let sim = server
        .call_stellar_create_account(StellarCreateAccountArgs {
            chain_id: "stellar:testnet".to_owned(),
            source: source_g.clone(),
            destination: destination_g.clone(),
            starting_balance: serde_json::from_str(r#""2 XLM""#).unwrap(),
            classic_base: None,
            business_id: None,
        })
        .await
        .expect("simulate must not error");
    let sim_json = call_result_json(&sim);
    assert_ne!(
        sim.is_error,
        Some(true),
        "simulate must succeed: {sim_json}"
    );
    let data = sim_json.get("data").expect("simulate carries data");

    let commit = server
        .call_stellar_create_account_commit(StellarCreateAccountCommitArgs {
            chain_id: "stellar:testnet".to_owned(),
            source: source_g,
            destination: destination_g,
            starting_balance: serde_json::from_str(r#""2 XLM""#).unwrap(),
            nonce: Some(data["nonce"].as_str().expect("nonce").to_owned()),
            expires_at_unix_ms: Some(data["expires_at_unix_ms"].as_u64().expect("expires")),
            envelope_xdr: Some(data["envelope_xdr"].as_str().expect("envelope").to_owned()),
            approval_nonce: None,
            business_id: None,
        })
        .await
        .expect("commit must not error");

    let (tx_hash, envelope_hash) = assert_timeout_records(&profile, &profile_name, &commit);

    // The record is what makes a second attempt at the same sequence refuse,
    // and what `stellar_transaction_status` addresses.
    let status = server
        .call_stellar_transaction_status(StellarTransactionStatusArgs {
            chain_id: "stellar:testnet".to_owned(),
            tx_hash: Some(tx_hash),
            business_id: None,
            retry_recovery: false,
        })
        .await
        .expect("the status tool must not error");
    let status_json = call_result_json(&status);
    assert_eq!(
        status_json["data"]["record"]["envelope_hash"], envelope_hash,
        "the status tool addresses the record the commit wrote: {status_json}"
    );
}

// ─────────────────────────────────────────────────────────────────────────────
// stellar_sep43_sign_and_submit_transaction
// ─────────────────────────────────────────────────────────────────────────────

/// A timed-out SEP-43 submission leaves the record its recovery protocol names.
///
/// The envelope is the caller's, so the policy engine sizes no value and no
/// spending-window reservation is taken. The receipt and the pending row are
/// what make the timeout reconcilable and the sequence protected, and the
/// tool's `status: "pending"` response contract is unchanged. Every request of
/// the call, the send included, carries the profile's RPC credential.
#[tokio::test]
#[serial]
async fn a_timed_out_sep43_submission_is_recorded_and_reconcilable() {
    let _data_root = crate::common::isolated_data_root();
    keyring_mock::install().expect("mock keyring store init");
    install_test_nonce_key();

    let seed = [0x76_u8; 32];
    let envelope = stellar_agent_test_support::signed_envelope::SignedTestEnvelope::builder(seed)
        .sequence(SOURCE_SEQ + 1)
        .build();
    let source_g = envelope.source().to_owned();
    let mock_server = MockServer::start().await;
    Mock::given(method("POST"))
        .respond_with(crate::common::TimeoutRpc::new(vec![(
            account_ledger_key_xdr(&source_g),
            account_entry_xdr_with_seq(&source_g, SOURCE_BALANCE_STROOPS, 0, SOURCE_SEQ),
        )]))
        .mount(&mock_server)
        .await;

    // The tool checks the loaded signing key against the profile's signer
    // account, so that account is the source's own address here.
    let mut profile = seeded_timeout_profile(&mock_server.uri(), &source_g, seed);
    crate::common::bind_rpc_credential(
        &mut profile,
        stellar_agent_core::profile::schema::ProviderRole::Primary,
        true,
    );
    let server = WalletServer::new(profile.clone()).expect("WalletServer::new");
    let profile_name = server.profile_name_for_approval();

    let (result, clients) = crate::common::clients_built_by(
        server.call_stellar_sep43_sign_and_submit_transaction(Sep43SignAndSubmitTransactionArgs {
            chain_id: "stellar:testnet".to_owned(),
            transaction_xdr: envelope.envelope_xdr().to_owned(),
            network_passphrase: None,
            address: None,
            approval_nonce: None,
        }),
    )
    .await;
    let result = result.expect("the tool must not error");
    assert_eq!(clients, 1, "the gates and the send share one client");
    crate::common::assert_every_request_carried_the_credential(&mock_server).await;

    let json = call_result_json(&result);
    assert_eq!(
        json["data"]["status"], "pending",
        "the tool's response contract is unchanged: {json}"
    );
    let tx_hash = json["data"]["txHash"]
        .as_str()
        .unwrap_or_else(|| panic!("the pending response carries the hash: {json}"))
        .to_owned();

    // The record is keyed on the bytes that were sent, which carry the
    // signature the tool added.
    let signed_xdr = json["data"]["signedTxXdr"]
        .as_str()
        .unwrap_or_else(|| panic!("the response carries the signed envelope: {json}"));
    let envelope_hash = stellar_agent_network::envelope_hash_hex(signed_xdr);
    let receipts = ReceiptStore::open(&profile_name).expect("receipt store");
    let receipt = receipts
        .get(&envelope_hash)
        .expect("receipt store read")
        .expect("the submission is recorded");
    assert_eq!(receipt.status, ReceiptStatus::Pending);
    assert!(receipt.submitted, "the record says the bytes left");
    assert_eq!(receipt.source, source_g, "the record names the source");

    let rows = crate::common::audit_rows(&profile);
    assert_eq!(
        crate::common::rows_of_kind(&rows, "value_action_pending").len(),
        1,
        "a pending row is written before the send: {rows:?}"
    );

    // And `stellar_transaction_status` finds it.
    let status = server
        .call_stellar_transaction_status(StellarTransactionStatusArgs {
            chain_id: "stellar:testnet".to_owned(),
            tx_hash: Some(tx_hash),
            business_id: None,
            retry_recovery: false,
        })
        .await
        .expect("the status tool must not error");
    let status_json = call_result_json(&status);
    assert_eq!(
        status_json["data"]["record"]["envelope_hash"], envelope_hash,
        "the status tool addresses the record the tool wrote: {status_json}"
    );
}

/// The log of a reported SEP-43 submission names the ledger of a confirmed
/// transaction and no ledger for a pending one.
#[test]
#[serial]
fn a_sep43_submission_logs_the_ledger_only_when_confirmed() {
    let _data_root = crate::common::isolated_data_root();
    keyring_mock::install().expect("mock keyring store init");
    install_test_nonce_key();
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("runtime");

    for (seed, confirmed_in, status) in [
        ([0x79_u8; 32], Some(1_001), "success"),
        ([0x7A_u8; 32], None, "pending"),
    ] {
        let envelope =
            stellar_agent_test_support::signed_envelope::SignedTestEnvelope::builder(seed)
                .sequence(SOURCE_SEQ + 1)
                .build();
        let mut rpc = crate::common::TimeoutRpc::new(vec![(
            account_ledger_key_xdr(envelope.source()),
            account_entry_xdr_with_seq(envelope.source(), SOURCE_BALANCE_STROOPS, 0, SOURCE_SEQ),
        )]);
        if let Some(ledger) = confirmed_in {
            rpc = rpc.confirming_in(ledger);
        }
        let logs = stellar_agent_test_support::with_captured_logs(|| {
            runtime.block_on(async {
                let mock_server = MockServer::start().await;
                Mock::given(method("POST"))
                    .respond_with(rpc)
                    .mount(&mock_server)
                    .await;
                let (_, server, _) = timeout_server(&mock_server.uri(), envelope.source(), seed);
                let result = server
                    .call_stellar_sep43_sign_and_submit_transaction(
                        Sep43SignAndSubmitTransactionArgs {
                            chain_id: "stellar:testnet".to_owned(),
                            transaction_xdr: envelope.envelope_xdr().to_owned(),
                            network_passphrase: None,
                            address: None,
                            approval_nonce: None,
                        },
                    )
                    .await
                    .expect("the tool must not error");
                assert_eq!(call_result_json(&result)["data"]["status"], status);
            });
        });
        let event = logs
            .lines()
            .find(|line| line.contains("sep43_sign_and_submit: submission reported"))
            .unwrap_or_else(|| panic!("the submission is logged: {logs}"));
        match confirmed_in {
            Some(ledger) => assert!(event.contains(&format!("ledger={ledger}")), "{event}"),
            None => assert!(!event.contains("ledger="), "{event}"),
        }
    }
}

async fn submit_muxed_source(mock_server: &MockServer) -> rmcp::model::CallToolResult {
    keyring_mock::install().expect("mock keyring store init");
    install_test_nonce_key();

    let seed = [0x77_u8; 32];
    let envelope = stellar_agent_test_support::signed_envelope::SignedTestEnvelope::builder(seed)
        .sequence(SOURCE_SEQ + 1)
        .muxed_source_id(42)
        .build();
    let source_g = envelope.source().to_owned();
    Mock::given(method("POST"))
        .respond_with(crate::common::TimeoutRpc::new(vec![(
            account_ledger_key_xdr(&source_g),
            account_entry_xdr_with_seq(&source_g, SOURCE_BALANCE_STROOPS, 0, SOURCE_SEQ),
        )]))
        .mount(mock_server)
        .await;

    let (_profile, server, _) = timeout_server(&mock_server.uri(), &source_g, seed);

    server
        .call_stellar_sep43_sign_and_submit_transaction(Sep43SignAndSubmitTransactionArgs {
            chain_id: "stellar:testnet".to_owned(),
            transaction_xdr: envelope.envelope_xdr().to_owned(),
            network_passphrase: None,
            address: None,
            approval_nonce: None,
        })
        .await
        .expect("the tool must not error")
}

/// A muxed transaction source reaches the send through the SEP-43 tool.
#[tokio::test]
#[serial]
async fn a_muxed_source_reaches_the_send_through_sep43() {
    let _data_root = crate::common::isolated_data_root();
    let result = submit_muxed_source(&MockServer::start().await).await;
    let json = call_result_json(&result);
    assert_eq!(
        json["data"]["status"], "pending",
        "a muxed source must not be refused before the send: {json}"
    );
}

#[tokio::test]
#[serial]
async fn a_failed_sep43_submission_names_the_transaction_and_envelope() {
    let _data_root = crate::common::isolated_data_root();
    let rpc = MockServer::start().await;
    crate::common::report_failed_transaction(&rpc, None).await;
    let result = submit_muxed_source(&rpc).await;
    crate::common::assert_failed_submission(
        &rpc, &result, "sep43.rpc_error",
        "rpc error: submission_failed: operation 'unknown' failed with result code 'unknown (no result XDR)'",
    ).await;
}

/// A SEP-43 submission the endpoint reports as successful writes no submitted
/// row and keeps its pending row owed.
///
/// A reported success is an endpoint claim, not authenticated evidence, so the
/// pending row the recorder wrote before the send stays owed, and reconciling
/// the same transaction through the status tool appends no settled row either.
#[tokio::test]
#[serial]
async fn a_reported_sep43_success_keeps_its_pending_row_owed() {
    let _data_root = crate::common::isolated_data_root();
    keyring_mock::install().expect("mock keyring store init");
    install_test_nonce_key();

    let seed = [0x78_u8; 32];
    let envelope = stellar_agent_test_support::signed_envelope::SignedTestEnvelope::builder(seed)
        .sequence(SOURCE_SEQ + 1)
        .build();
    let source_g = envelope.source().to_owned();
    let mock_server = MockServer::start().await;
    Mock::given(method("POST"))
        .respond_with(
            crate::common::TimeoutRpc::new(vec![(
                account_ledger_key_xdr(&source_g),
                account_entry_xdr_with_seq(&source_g, SOURCE_BALANCE_STROOPS, 0, SOURCE_SEQ),
            )])
            .confirming_in(1_001),
        )
        .mount(&mock_server)
        .await;

    let (profile, server, _) = timeout_server(&mock_server.uri(), &source_g, seed);

    let result = server
        .call_stellar_sep43_sign_and_submit_transaction(Sep43SignAndSubmitTransactionArgs {
            chain_id: "stellar:testnet".to_owned(),
            transaction_xdr: envelope.envelope_xdr().to_owned(),
            network_passphrase: None,
            address: None,
            approval_nonce: None,
        })
        .await
        .expect("the tool must not error");

    let json = call_result_json(&result);
    assert_eq!(
        json["data"]["status"], "success",
        "the endpoint reports success: {json}"
    );

    let rows = crate::common::audit_rows(&profile);
    assert!(
        crate::common::rows_of_kind(&rows, "value_action_submitted").is_empty(),
        "a reported success writes no submitted row: {rows:?}"
    );
    let pending = crate::common::rows_of_kind(&rows, "value_action_pending");
    assert_eq!(
        pending.len(),
        1,
        "the pending row is written once: {rows:?}"
    );

    let signed_xdr = json["data"]["signedTxXdr"]
        .as_str()
        .unwrap_or_else(|| panic!("the response carries the signed envelope: {json}"));
    let envelope_hash = stellar_agent_network::envelope_hash_hex(signed_xdr);
    assert_eq!(
        pending[0]["envelope_hash"], envelope_hash,
        "the pending row names the submission: {rows:?}"
    );
    let requests = mock_server.received_requests().await.unwrap();
    let sends: Vec<serde_json::Value> = requests
        .iter()
        .map(|request| serde_json::from_slice(&request.body).unwrap())
        .filter(|request: &serde_json::Value| request["method"] == "sendTransaction")
        .collect();
    assert_eq!(sends.len(), 1);
    assert_eq!(sends[0]["params"]["transaction"], signed_xdr);
    let actual_hash = stellar_agent_test_support::signed_envelope::transaction_hash_hex(
        signed_xdr,
        stellar_agent_core::profile::caip2::TESTNET_PASSPHRASE,
    );
    assert_eq!(json["data"]["txHash"], actual_hash);
    for request in &requests {
        let body: serde_json::Value = serde_json::from_slice(&request.body).unwrap();
        if body["method"] == "getTransaction" {
            assert_eq!(body["params"]["hash"], actual_hash);
        }
    }
    let profile_name = server.profile_name_for_approval();
    let writer = stellar_agent_core::audit_log::AuditWriterRegistry::get_or_open_keyed(
        &profile_name,
        &profile.audit_log_path,
        stellar_agent_network::keyring::keyed_audit_access(
            &profile,
            &profile_name,
            stellar_agent_core::audit_log::BindingCheck::Enforce,
        )
        .expect("audit access"),
    )
    .expect("the server's cached writer");
    let settlement = stellar_agent_core::audit_log::reader::try_value_action_settlement(
        &writer.lock().unwrap(),
        &envelope_hash,
    )
    .unwrap();
    assert!(
        matches!(
            settlement,
            stellar_agent_core::audit_log::reader::ValueActionSettlement::Owed(_)
        ),
        "the pending row stays owed: {settlement:?}"
    );

    // Reconciling the same transaction appends no settled row.
    let tx_hash = json["data"]["txHash"]
        .as_str()
        .unwrap_or_else(|| panic!("the response carries the hash: {json}"))
        .to_owned();
    let status = server
        .call_stellar_transaction_status(StellarTransactionStatusArgs {
            chain_id: "stellar:testnet".to_owned(),
            tx_hash: Some(tx_hash),
            business_id: None,
            retry_recovery: false,
        })
        .await
        .expect("the status tool must not error");
    assert_ne!(status.is_error, Some(true), "reconciliation must succeed");
    let rows_after = crate::common::audit_rows(&profile);
    for kind in ["value_action_submitted", "value_action_failed"] {
        assert!(
            crate::common::rows_of_kind(&rows_after, kind).is_empty(),
            "reconciling a reported success appends no {kind} row: {rows_after:?}"
        );
    }
    assert_eq!(
        crate::common::rows_of_kind(&rows_after, "value_action_pending").len(),
        1,
        "reconciling appends no second pending row: {rows_after:?}"
    );
}

/// An approved SEP-43 submission that the endpoint confirms returns the signed
/// envelope and its hash, and the send spends the approval.
#[tokio::test]
#[serial]
async fn an_approved_sep43_submission_reports_success_and_spends_the_approval() {
    use base64::Engine as _;
    use stellar_agent_core::approval::attestation::{compute_attestation_v4, envelope_sha256};
    use stellar_agent_core::approval::{
        ApprovalKind, AttestationBinding, AttestedApprover, PendingApprovalStore,
        process_uid_for_attestation,
    };
    use stellar_agent_core::policy::{ApprovalRequest, Decision};
    use stellar_agent_core::{PolicyDocument, PolicyEngineV1, PolicyRule, RuleMatch, ScopeId};

    let _root = crate::common::isolated_data_root();
    keyring_mock::install().expect("mock keyring");
    install_test_nonce_key();
    let seed = [0x79; 32];
    let envelope = stellar_agent_test_support::signed_envelope::SignedTestEnvelope::builder(seed)
        .sequence(SOURCE_SEQ + 1)
        .build();
    let xdr = envelope.envelope_xdr().to_owned();
    let rpc = MockServer::start().await;
    Mock::given(method("POST"))
        .respond_with(
            crate::common::TimeoutRpc::new(vec![(
                account_ledger_key_xdr(envelope.source()),
                account_entry_xdr_with_seq(
                    envelope.source(),
                    SOURCE_BALANCE_STROOPS,
                    0,
                    SOURCE_SEQ,
                ),
            )])
            .confirming_in(1001),
        )
        .mount(&rpc)
        .await;
    let (profile, mut server, _) = timeout_server(&rpc.uri(), envelope.source(), seed);
    let approvals = tempfile::TempDir::new().expect("approval dir");
    server.set_approval_dir_for_test(approvals.path().to_owned());
    let attestation_key = [0xD2_u8; 32];
    keyring_core::Entry::new(
        &profile.attestation_key_id.service,
        &profile.attestation_key_id.account,
    )
    .expect("Entry::new")
    .set_password(&base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(attestation_key))
    .expect("set_password");
    let name = server.profile_name_for_approval();
    let rule = |tool: &str, decision| PolicyRule {
        r#match: RuleMatch {
            tool: tool.into(),
            chain: "*".into(),
        },
        criteria: vec![],
        decision,
        allow_opaque_signing: false,
    };
    server.set_policy_engine_for_test(std::sync::Arc::new(PolicyEngineV1::new(
        PolicyDocument {
            version: 1,
            scope: ScopeId::AllProfiles,
            signature: None,
            rules: vec![
                rule(
                    "stellar_sep43_sign_and_submit_transaction",
                    Decision::RequireApproval(ApprovalRequest::new("rule".into(), 600)),
                ),
                rule("*", Decision::Allow),
            ],
        },
        name.clone(),
    )));
    let args = |nonce: Option<String>| Sep43SignAndSubmitTransactionArgs {
        chain_id: "stellar:testnet".into(),
        transaction_xdr: xdr.clone(),
        network_passphrase: None,
        address: None,
        approval_nonce: nonce,
    };
    let first = server
        .call_stellar_sep43_sign_and_submit_transaction(args(None))
        .await
        .expect("first call");
    let first = call_result_json(&first);
    let nonce = first["data"]["approval"]["approval_nonce"]
        .as_str()
        .unwrap_or_else(|| panic!("a pending approval: {first}"))
        .to_owned();
    let store_path = approvals.path().join(format!("{name}.toml"));
    let mut store = PendingApprovalStore::open(store_path.clone()).expect("approval store");
    let entry = store.get(&nonce).cloned().expect("the stored approval");
    let blob = compute_attestation_v4(
        &attestation_key,
        &AttestationBinding::new(&name, "stellar:testnet"),
        &nonce,
        &envelope_sha256(xdr.as_bytes()),
        &process_uid_for_attestation().expect("process uid"),
        &entry.attested_lifetime(),
        &AttestedApprover::Local,
    );
    store
        .record_attestation(&nonce, blob, AttestedApprover::Local)
        .expect("attestation");
    drop(store);
    let second = server
        .call_stellar_sep43_sign_and_submit_transaction(args(Some(nonce.clone())))
        .await
        .expect("approved call");
    let second = call_result_json(&second);
    assert_eq!(second["ok"], true, "{second}");
    assert_eq!(second["data"]["status"], "success", "{second}");
    assert!(second["data"]["signedTxXdr"].is_string(), "{second}");
    let tx_hash = second["data"]["txHash"].as_str().expect("txHash");
    assert_eq!(tx_hash.len(), 64, "{second}");
    let store = PendingApprovalStore::open(store_path).expect("approval store");
    assert!(
        matches!(
            store.get(&nonce).expect("the entry").kind,
            ApprovalKind::Consumed { .. }
        ),
        "the send spends the approval"
    );
}

#[tokio::test]
#[serial]
async fn profile_chain_sep43_accounting_persists_rate_limit() {
    use stellar_agent_core::policy::Decision;
    use stellar_agent_core::policy::v1::criteria::state_store::{PolicyStateStore, StateKey};
    use stellar_agent_core::policy::v1::criteria::{
        per_period_cap::Window, rate_limit::RateLimitCriterion,
    };
    use stellar_agent_core::{PolicyDocument, PolicyEngineV1, PolicyRule, RuleMatch, ScopeId};
    use stellar_agent_network::policy_state::PersistedWindowStore;
    use stellar_agent_test_support::signed_envelope::SignedTestEnvelope;

    let _root = crate::common::isolated_data_root();
    keyring_mock::install().expect("mock keyring");
    install_test_nonce_key();
    let seed = [0x73; 32];
    let first = SignedTestEnvelope::builder(seed)
        .sequence(SOURCE_SEQ + 1)
        .build();
    let second = SignedTestEnvelope::builder(seed)
        .sequence(SOURCE_SEQ + 2)
        .build();
    assert_ne!(first.envelope_xdr(), second.envelope_xdr());
    let rpc = MockServer::start().await;
    Mock::given(method("POST"))
        .respond_with(
            crate::common::TimeoutRpc::new(vec![(
                account_ledger_key_xdr(first.source()),
                account_entry_xdr_with_seq(first.source(), SOURCE_BALANCE_STROOPS, 0, SOURCE_SEQ),
            )])
            .confirming_in(1001),
        )
        .mount(&rpc)
        .await;
    let (profile, mut server, _) = timeout_server(&rpc.uri(), first.source(), seed);
    let name = server.profile_name_for_approval();
    server.set_policy_engine_for_test(std::sync::Arc::new(PolicyEngineV1::new(
        PolicyDocument {
            version: 1,
            scope: ScopeId::AllProfiles,
            signature: None,
            rules: vec![
                PolicyRule {
                    r#match: RuleMatch {
                        tool: "stellar_sep43_sign_and_submit_transaction".into(),
                        chain: "stellar:testnet".into(),
                    },
                    criteria: vec![Box::new(RateLimitCriterion::new(
                        Window::parse("1d").expect("window"),
                        1,
                    ))],
                    decision: Decision::Allow,
                    allow_opaque_signing: false,
                },
                PolicyRule {
                    r#match: RuleMatch {
                        tool: "*".into(),
                        chain: "*".into(),
                    },
                    criteria: vec![],
                    decision: Decision::Allow,
                    allow_opaque_signing: false,
                },
            ],
        },
        name.clone(),
    )));
    let args = |envelope: &SignedTestEnvelope| Sep43SignAndSubmitTransactionArgs {
        chain_id: "stellar:testnet".into(),
        transaction_xdr: envelope.envelope_xdr().into(),
        network_passphrase: None,
        address: None,
        approval_nonce: None,
    };
    let submitted = server
        .call_stellar_sep43_sign_and_submit_transaction(args(&first))
        .await
        .expect("first submission");
    let submitted = call_result_json(&submitted);
    assert_eq!(submitted["ok"], true, "{submitted}");
    assert_eq!(submitted["data"]["status"], "success", "{submitted}");
    let state = PolicyStateStore::new();
    let disk = PersistedWindowStore::for_profile(&name);
    disk.load_into(&name, &profile, &state)
        .expect("persisted count");
    assert_eq!(
        state
            .query_window(
                &StateKey::new(&name, 1, "rate_limit", 86_400),
                stellar_agent_core::timefmt::now_unix_ms().expect("clock"),
            )
            .expect("rate window"),
        (1, 1)
    );
    // The reported success keeps its reservation as possible spending.
    let held = disk.pending_reservations(&profile).expect("reservations");
    assert_eq!(held.len(), 1, "{held:?}");
    let signed_xdr = submitted["data"]["signedTxXdr"]
        .as_str()
        .unwrap_or_else(|| panic!("the response carries the signed envelope: {submitted}"));
    assert_eq!(
        held[0].id,
        stellar_agent_network::envelope_hash_hex(signed_xdr)
    );
    let refused = server
        .call_stellar_sep43_sign_and_submit_transaction(args(&second))
        .await
        .expect("second submission refusal");
    assert_eq!(
        crate::common::assert_business_envelope(&refused).0,
        "policy.deny.rate_limit_exceeded"
    );
    let requests = rpc.received_requests().await.expect("RPC requests");
    assert_eq!(
        requests.iter().filter(|request| {
            serde_json::from_slice::<serde_json::Value>(&request.body)
                .expect("JSON-RPC")["method"] == "sendTransaction"
        }).count(),
        1
    );
}
