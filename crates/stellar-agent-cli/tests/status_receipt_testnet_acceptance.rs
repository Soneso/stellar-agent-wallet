//! Testnet acceptance: `tx status` and `tx receipt clear` select their target
//! from the authenticated wallet state before any settlement or network step.
//!
//! # What this proves
//!
//! Live portion:
//!
//! 1. A real Testnet payment through the test-built binary (`stellar-agent pay`
//!    under a signed V1 policy with a `per_period_cap` rule) records a receipt
//!    and an untimed spending-window hold, then submits. `tx status <HASH>`
//!    reports the chain's `SUCCESS` for the actual submitted hash, with
//!    `operation: null`, `record.reservation_open: true`, and the full muxed
//!    destination. An unknown business id refuses with `operation.unknown`
//!    without changing the window. `tx receipt clear --acknowledge` refuses
//!    the open untimed hold with `submission.unbounded_exposure`,
//!    `--acknowledge --acknowledge-unbounded` clears it and releases the hold,
//!    and a repeat clear refuses with `submission.not_clearable`. MCP then
//!    inspects that same receipt and preserves the full muxed destination and
//!    shared facts.
//! 2. A serial shared-wallet case (`shared_wallet_cli_clear_is_visible_to_mcp_status`)
//!    clears an ordinary untimed exposure through CLI `tx receipt clear` on a
//!    disposable shared wallet. The profile is standard and the operation opens
//!    with standard provenance, so the public clear asks no oracle.
//!    A separate direct library `ReadOracle::verify` check validates the public
//!    Testnet RPC endpoint against the protected Testnet identity and protocol
//!    rule, outside the clear and without configured independent providers.
//!    Serial MCP `stellar_transaction_status` inspection of the same wallet
//!    asserts matching receipt status, retained operation identity, and released
//!    hold accounting.
//!
//! Fixture portion, no endpoint: a retained Testnet operation is seeded
//! through the library's own producers (open, mint, claim, expose,
//! `sent_outcome_unknown`) under a profile that opened with
//! mainnet-equivalent protections. The profile's endpoint names a host that
//! does not resolve, so any request would fail the command. `tx status
//! --business-id` then reports the same projection, `UNKNOWN`, under the
//! protected, the switched-to-standard and the re-protected profile, with exit
//! 0 and therefore no endpoint read. An operation without an exposed hash
//! projects with no network at all, and an unknown business id refuses.
//!
//! # What this does not prove
//!
//! Public protected-Testnet submission stays latched, so retained records come
//! from the library. Paired protected-Testnet settlement and recovery are
//! outside this target's scope.
//! Credentialed multi-provider oracle execution lives in
//! `oracle_outcome_testnet_acceptance`.
//! No live case clears a protected Testnet exposure through `tx receipt clear`
//! with a configured independent oracle. The pending maintainer gate is
//! "protected Testnet receipt clear, configured oracle, live".
//! Its offline evidence is the binary unit test
//! `commands::tx::receipt::tests::public_protected_testnet_clear_enforces_oracle_rules`.
//!
//! Every account and key is fresh per run, and every child runs in an
//! isolated data root on the encrypted headless keyring.
//!
//! Gated behind `testnet-acceptance`:
//!
//! ```text
//! cargo test -p stellar-agent-cli --features testnet-acceptance \
//!   --test status_receipt_testnet_acceptance
//! ```

#![cfg(feature = "testnet-acceptance")]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "test-only; panics and unwraps are acceptable in testnet acceptance tests"
)]

#[path = "cli/v1_ceremony.rs"]
mod v1_ceremony;

use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde_json::Value;
use stellar_agent_core::audit_log::AuditWriter;
use stellar_agent_core::profile::ProtectionSetting;
use stellar_agent_core::profile::schema::{PolicyEngineKind, Profile};
use stellar_agent_network::policy_state::{
    AttemptAuthorization, AttemptEnvelope, AttemptRequest, BusinessId, DomainBinding,
    ExposureIdentity, IntentSlot, MintAuthority, MintRequest, OpenOutcome, OpenRequest,
    OperationKind, OperationLink, OperationRecorder, OperationState, OperationTool,
    PersistedWindowStore, PolicyAuthorityBinding, TransitionEvidence,
};
use stellar_agent_network::{StellarRpcClient, fetch_account};
use v1_ceremony::{IsolatedHome, Keypair, policy_document, policy_rule};

const TESTNET_RPC_URL: &str = "https://soroban-testnet.stellar.org";
const TESTNET_FRIENDBOT_URL: &str = "https://friendbot.stellar.org";

/// The profile of the live portion.
const LIVE_PROFILE: &str = "status-receipt-acceptance";

/// The profile of the fixture portion.
const RETAINED_PROFILE: &str = "status-receipt-retained";

/// The profile of the serial CLI-clear to MCP-status shared-wallet portion.
const SHARED_PROFILE: &str = "status-receipt-shared";

/// The business id of the shared-wallet exposure cleared by CLI and read by MCP.
const SHARED_BUSINESS_ID: &str = "shared-wallet-cleared";

/// An endpoint host that does not resolve: any request fails the command.
const UNREACHABLE_RPC_URL: &str = "https://rpc.example.invalid";

/// The `per_period_cap` rule's cap: 100 XLM, in stroops. The rule makes the
/// payment take a spending-window hold.
const CAP_STROOPS: i64 = 1_000_000_000;

/// The variable the payment child reads the source secret from.
const PAY_SECRET_ENV: &str = "STATUS_RECEIPT_ACCEPTANCE_SECRET";

/// A business id no operation of either profile carries.
const UNKNOWN_BUSINESS_ID: &str = "status-receipt-unknown";

/// The retained operation with an exposed classic hash.
const EXPOSED_BUSINESS_ID: &str = "retained-exposed";

/// The retained operation that never exposed an attempt.
const UNEXPOSED_BUSINESS_ID: &str = "retained-unexposed";

/// The source account of the seeded exposure.
const SEEDED_SOURCE: &str = "GAQAA5L65LSYH7CQ3VTJ7F3HHLGCL3DSLAR2Y47263D56MNNGHSQSTVY";

async fn fund_via_friendbot(g_strkey: &str) {
    stellar_agent_test_support::testnet_helpers::friendbot_fund(&format!(
        "{TESTNET_FRIENDBOT_URL}?addr={g_strkey}"
    ))
    .await
    .expect("Friendbot funds the account");
}

async fn wait_until_account_queryable(g_strkey: &str) {
    let client = StellarRpcClient::new(TESTNET_RPC_URL).expect("rpc client");
    for _ in 0..30 {
        if fetch_account(&client, g_strkey, &[]).await.is_ok() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
    panic!("funded account {g_strkey} did not become RPC-queryable in time");
}

/// The bytes of `profile`'s spending-window file in `home`.
fn window_bytes(home: &IsolatedHome, profile: &str) -> Vec<u8> {
    std::fs::read(home.path().join("policy").join(format!("{profile}.window"))).unwrap_or_default()
}

/// A real payment's status and clear select from the wallet's own state:
/// the chain's answer for the submitted hash with its open untimed hold,
/// `operation.unknown` for an unknown business id with no window change,
/// `submission.unbounded_exposure` on `--acknowledge` alone, release on
/// `--acknowledge --acknowledge-unbounded`, and `submission.not_clearable`
/// on a repeat clear. MCP inspects the same submitted receipt.
#[tokio::test]
#[serial_test::serial]
async fn status_and_clear_select_a_real_testnet_payment() {
    let source = Keypair::generate();
    let destination = Keypair::generate();
    let owner = Keypair::generate();
    fund_via_friendbot(source.public()).await;
    fund_via_friendbot(destination.public()).await;
    wait_until_account_queryable(source.public()).await;
    wait_until_account_queryable(destination.public()).await;

    let home = IsolatedHome::new();
    home.init_profile(LIVE_PROFILE, &["--rpc-url", TESTNET_RPC_URL]);
    home.rotate_audit_key(LIVE_PROFILE);
    home.enroll_owner_key(LIVE_PROFILE, &owner);
    home.write_policy(
        LIVE_PROFILE,
        &policy_document(
            LIVE_PROFILE,
            &[policy_rule(
                "*",
                "*",
                &format!(
                    "[{{ kind = \"per_period_cap\", asset = \"native\", window = \"1d\", \
                     max_stroops = {CAP_STROOPS} }}]"
                ),
                "allow",
            )],
        ),
    );
    home.sign_policy(LIVE_PROFILE, &owner);

    // ── The payment ─────────────────────────────────────────────────────────
    let muxed_destination = format!(
        "{}",
        stellar_strkey::ed25519::MuxedAccount {
            ed25519: stellar_strkey::ed25519::PublicKey::from_string(destination.public())
                .expect("destination account")
                .0,
            id: u64::MAX,
        }
    );
    let paid = home.run(
        &[
            "pay",
            &muxed_destination,
            "1 XLM",
            "--source",
            source.public(),
            "--secret-env",
            PAY_SECRET_ENV,
            "--profile",
            LIVE_PROFILE,
            "--network",
            "testnet",
            "--rpc-url",
            TESTNET_RPC_URL,
            "--timeout-seconds",
            "60",
        ],
        &[(PAY_SECRET_ENV, source.secret())],
    );
    let tx_hash = match paid.code {
        0 => paid.envelope["data"]["tx_hash"].as_str(),
        _ => {
            assert_eq!(
                paid.error_code(),
                "submission.tx_timeout",
                "a payment confirms or times out: {}",
                paid.envelope
            );
            paid.envelope["error"]["details"]["tx_hash"].as_str()
        }
    }
    .unwrap_or_else(|| panic!("the payment names its hash: {}", paid.envelope))
    .to_owned();

    // ── Status of the submitted hash ────────────────────────────────────────
    let mut settled = None;
    for _ in 0..30 {
        let status = home.run_ok(&["tx", "status", &tx_hash, "--profile", LIVE_PROFILE], &[]);
        if status["data"]["chain_status"] == "SUCCESS" {
            settled = Some(status);
            break;
        }
        tokio::time::sleep(Duration::from_secs(2)).await;
    }
    let settled = settled.expect("the payment confirms on testnet within the poll window");
    let data = &settled["data"];
    assert_eq!(data["tx_hash"], tx_hash.as_str(), "{settled}");
    assert_eq!(
        data.get("operation"),
        Some(&Value::Null),
        "an ordinary testnet payment retains no operation: {settled}"
    );
    assert_eq!(data["record"]["status"], "success", "{settled}");
    assert_eq!(data["record"]["reservation_open"], true, "{settled}");
    assert_eq!(data["record"]["destination"], muxed_destination);
    assert!(data["record"].get("destinations").is_none());
    let envelope_hash = data["record"]["envelope_hash"]
        .as_str()
        .unwrap_or_else(|| panic!("the receipt names its envelope: {settled}"))
        .to_owned();
    // Standard testnet classic envelopes carry no time bound, so the
    // `per_period_cap` hold stays open after a reported `SUCCESS`.
    assert_eq!(
        data["record"]["reservation_open"], true,
        "an untimed hold stays open after reported SUCCESS: {settled}"
    );
    assert_eq!(
        data["reservation"]["envelope_hash"],
        envelope_hash.as_str(),
        "{settled}"
    );
    assert_eq!(data["reservation"]["operator_required"], false, "{settled}");
    assert!(
        data.get("pending_reservations").is_none(),
        "CLI present_status::<false> has no pending_reservations member: {settled}"
    );

    // ── Unknown business ids refuse before any settlement step ──────────────
    let window = window_bytes(&home, LIVE_PROFILE);
    for args in [
        vec![
            "tx",
            "status",
            "--business-id",
            UNKNOWN_BUSINESS_ID,
            "--profile",
            LIVE_PROFILE,
        ],
        vec![
            "tx",
            "status",
            &tx_hash,
            "--business-id",
            UNKNOWN_BUSINESS_ID,
            "--profile",
            LIVE_PROFILE,
        ],
    ] {
        let refused = home.run(&args, &[]);
        assert_eq!(refused.code, 1, "{args:?}: {}", refused.envelope);
        assert_eq!(
            refused.error_code(),
            "operation.unknown",
            "{args:?}: {}",
            refused.envelope
        );
    }
    assert_eq!(
        window_bytes(&home, LIVE_PROFILE),
        window,
        "a refused selector leaves the spending window unchanged"
    );

    // ── The untimed hold stays open after reported SUCCESS: `--acknowledge`
    //    alone refuses `submission.unbounded_exposure`; both flags clear and
    //    release it; a repeat clear refuses `submission.not_clearable` ───────
    let without_unbounded = home.run(
        &[
            "tx",
            "receipt",
            "clear",
            &envelope_hash,
            "--profile",
            LIVE_PROFILE,
            "--acknowledge",
        ],
        &[],
    );
    assert_eq!(without_unbounded.code, 1, "{}", without_unbounded.envelope);
    assert_eq!(
        without_unbounded.error_code(),
        "submission.unbounded_exposure",
        "{}",
        without_unbounded.envelope
    );
    assert!(
        home.audit_rows(LIVE_PROFILE, "submission_receipt_cleared")
            .is_empty(),
        "a refused clear writes no clear row"
    );
    let still_open = home.run_ok(&["tx", "status", &tx_hash, "--profile", LIVE_PROFILE], &[]);
    assert_eq!(
        still_open["data"]["record"]["destination"],
        muxed_destination
    );
    assert_eq!(
        still_open["data"]["record"]["status"], "success",
        "the refused clear leaves the receipt: {still_open}"
    );
    assert_eq!(
        still_open["data"]["record"]["reservation_open"], true,
        "the refused clear leaves the untimed hold open: {still_open}"
    );
    assert_eq!(
        still_open["data"]["reservation"]["envelope_hash"],
        envelope_hash.as_str(),
        "{still_open}"
    );

    let cleared = home.run_ok(
        &[
            "tx",
            "receipt",
            "clear",
            &envelope_hash,
            "--profile",
            LIVE_PROFILE,
            "--acknowledge",
            "--acknowledge-unbounded",
        ],
        &[],
    );
    assert_eq!(
        cleared["data"]["envelope_hash"],
        envelope_hash.as_str(),
        "{cleared}"
    );
    assert_eq!(cleared["data"]["cleared_from"], "success", "{cleared}");
    assert_eq!(cleared["data"]["reservation_released"], true, "{cleared}");
    assert_eq!(
        cleared["data"]["destination"], muxed_destination,
        "{cleared}"
    );
    assert!(cleared["data"].get("destinations").is_none(), "{cleared}");
    let clear_rows = home.audit_rows(LIVE_PROFILE, "submission_receipt_cleared");
    assert_eq!(clear_rows.len(), 1, "{clear_rows:?}");
    assert_eq!(clear_rows[0]["envelope_hash"], envelope_hash.as_str());
    assert_eq!(clear_rows[0]["reservation_released"], true);
    assert_eq!(clear_rows[0]["unbounded_exposure"], true);

    let after = home.run_ok(&["tx", "status", &tx_hash, "--profile", LIVE_PROFILE], &[]);
    assert_eq!(after["data"]["chain_status"], "SUCCESS", "{after}");
    assert_eq!(
        after["data"]["record"]["status"], "cleared_by_operator",
        "the acknowledged unbounded clear marks the receipt: {after}"
    );
    assert_eq!(
        after["data"]["record"]["reservation_open"], false,
        "clearing the untimed hold releases it: {after}"
    );
    assert_eq!(
        after["data"]["record"]["destination"], muxed_destination,
        "{after}"
    );
    assert!(
        after["data"]["record"].get("destinations").is_none(),
        "{after}"
    );
    assert!(
        after["data"]["record"].get("ledger").is_none(),
        "CLI present_status::<false> omits absent record.ledger: {after}"
    );
    assert!(
        after["data"].get("reservation").is_none(),
        "CLI present_status::<false> omits absent reservation: {after}"
    );
    assert!(
        after["data"].get("pending_reservations").is_none(),
        "CLI present_status::<false> has no pending_reservations member: {after}"
    );

    let repeat = home.run(
        &[
            "tx",
            "receipt",
            "clear",
            &envelope_hash,
            "--profile",
            LIVE_PROFILE,
            "--acknowledge",
            "--acknowledge-unbounded",
        ],
        &[],
    );
    assert_eq!(repeat.code, 1, "{}", repeat.envelope);
    assert_eq!(
        repeat.error_code(),
        "submission.not_clearable",
        "a receipt already cleared by an operator is not clearable again: {}",
        repeat.envelope
    );
    assert_eq!(
        home.audit_rows(LIVE_PROFILE, "submission_receipt_cleared")
            .len(),
        1,
        "a refused repeat clear writes no second clear row"
    );
    let after_repeat = home.run_ok(&["tx", "status", &tx_hash, "--profile", LIVE_PROFILE], &[]);
    assert_eq!(
        after_repeat["data"]["record"]["status"], "cleared_by_operator",
        "the refused repeat clear leaves the receipt cleared: {after_repeat}"
    );
    assert_eq!(
        after_repeat["data"]["record"]["reservation_open"], false,
        "{after_repeat}"
    );

    // Inspect the actual submitted receipt from the same isolated wallet.
    let _storage_home = stellar_agent_test_support::StellarAgentHomeGuard::new(home.path());
    keyring_core::set_default_store(Arc::new(
        stellar_agent_headless_keyring::store::HeadlessStore::new(
            home.keyring_path(),
            stellar_agent_headless_keyring::crypto::ProtectionMode::EnvKey(Arc::new(
                zeroize::Zeroizing::new(home.headless_key()),
            )),
        ),
    ));
    let profile = stellar_agent_core::profile::loader::load_from_dir(
        LIVE_PROFILE,
        &home.path().join("profiles"),
        None,
    )
    .expect("load the submitted wallet");
    let server = stellar_agent_mcp::server::WalletServer::new(profile).expect("MCP wallet");
    let result = server
        .call_stellar_transaction_status(stellar_agent_mcp::server::StellarTransactionStatusArgs {
            chain_id: "stellar:testnet".to_owned(),
            tx_hash: Some(tx_hash),
            business_id: None,
            retry_recovery: false,
        })
        .await
        .expect("MCP status");
    assert_ne!(result.is_error, Some(true), "{result:?}");
    let mcp: Value = serde_json::from_str(&result.content[0].as_text().expect("text").text)
        .expect("MCP envelope");
    for field in [
        "tx_hash",
        "chain_status",
        "ledger",
        "reservation",
        "operation",
    ] {
        assert_eq!(mcp["data"][field], after["data"][field], "{field}: {mcp}");
    }
    assert_eq!(mcp["data"].get("reservation"), Some(&Value::Null), "{mcp}");
    assert!(mcp["data"].get("pending_reservations").is_none(), "{mcp}");
    for field in [
        "envelope_hash",
        "status",
        "ledger",
        "source_redacted",
        "sequence",
        "submitted",
        "reservation_open",
        "settlement_evidence",
        "destination",
    ] {
        assert_eq!(
            mcp["data"]["record"][field], after["data"]["record"][field],
            "{field}: {mcp}"
        );
    }
    assert!(mcp["data"]["record"].get("destinations").is_none());
    assert!(mcp["data"].get("business_id").is_none());
    assert!(mcp["data"].get("recovery").is_none());
    for field in [
        "failure_code",
        "ledger",
        "release_code",
        "settlement_decision_id",
    ] {
        assert_eq!(
            mcp["data"]["record"].get(field),
            Some(&Value::Null),
            "{field}: {mcp}"
        );
    }
}

/// The stored fixture profile, protected when `protected`.
fn retained_profile(home: &IsolatedHome, protected: bool) -> Profile {
    Profile::builder_testnet_named(
        RETAINED_PROFILE,
        "stellar-agent-signer",
        RETAINED_PROFILE,
        "stellar-agent-nonce",
        RETAINED_PROFILE,
    )
    .policy_engine(PolicyEngineKind::Noop)
    .protections(if protected {
        ProtectionSetting::MainnetEquivalent
    } else {
        ProtectionSetting::Standard
    })
    .rpc_url(UNREACHABLE_RPC_URL)
    .audit_log_path(
        home.path()
            .join("audit")
            .join(format!("{RETAINED_PROFILE}.jsonl")),
    )
    .build()
}

fn save(home: &IsolatedHome, profile: &Profile) {
    stellar_agent_core::profile::loader::save_to_dir(
        RETAINED_PROFILE,
        profile,
        &home.path().join("profiles"),
    )
    .expect("save profile");
}

/// Opens `business_id` through the library recorder.
fn open(
    window: &PersistedWindowStore,
    profile: &Profile,
    writer: &Mutex<AuditWriter>,
    business_id: &str,
    digest: [u8; 32],
) -> stellar_agent_network::policy_state::OperationHandle {
    let mut guard = writer.lock().expect("writer");
    let mut recorder = OperationRecorder::new(window, profile, &mut *guard, "open");
    match recorder
        .open(&OpenRequest {
            business_id: Some(BusinessId::parse(business_id).expect("business id")),
            tool: OperationTool::CliPay,
            kind: OperationKind::Pay,
            envelope_xdr: Some("AAAASTORED".to_owned()),
            intent: IntentSlot::Canonical {
                intent_digest: digest,
                intent: serde_json::json!({ "op": "pay" }),
            },
            prepared_decision: Some(serde_json::json!({ "decision": "allow" })),
            rule_ttl_ms: None,
        })
        .expect("open")
    {
        OpenOutcome::New(handle) => handle,
        other => panic!("a fresh business id opens a new operation: {other:?}"),
    }
}

/// Seeds the retained operations under the policy pin a mint compares with,
/// then removes the pin. Returns the exposed transaction hash.
fn seed_retained(profile: &Profile) -> String {
    use stellar_agent_core::policy::pin::{self, Pin, PinScope};
    use stellar_agent_core::policy::state_lock::WindowStoreLock;

    let window = PersistedWindowStore::for_profile(RETAINED_PROFILE);
    std::fs::create_dir_all(window.path().parent().expect("policy directory"))
        .expect("policy directory");
    let scope = PinScope::for_profile(window.path(), profile);
    {
        let lock = WindowStoreLock::acquire_for(window.path(), &profile.policy_window_state_key_id)
            .expect("window lock");
        pin::write_for_test(&lock, &scope, &Pin::new(1, [7; 32], [9; 32]).expect("pin"))
            .expect("write pin");
    }
    let writer = Arc::new(Mutex::new(
        AuditWriter::open(
            window
                .path()
                .with_file_name(format!("{RETAINED_PROFILE}.seed.jsonl")),
            None,
        )
        .expect("seed writer"),
    ));
    let tx_hash = [0x5c; 32];
    let envelope = [0xa3; 32];
    let now_ms = stellar_agent_core::timefmt::now_unix_ms().expect("clock");
    let handle = open(&window, profile, &writer, EXPOSED_BUSINESS_ID, tx_hash);
    let mint = MintRequest {
        pair_policy: stellar_agent_core::profile::receipt::PairExclusionPolicy::Checked,
        intent_digest: Some(tx_hash),
        predecessor: None,
        approval_operation: None,
        chain: profile.chain_id,
        consumer: stellar_agent_network::mainnet::MainnetConsumer::CliPay,
        binding: DomainBinding::Transaction {
            unsigned_envelope_sha256: envelope,
            tx_hash,
            source: SEEDED_SOURCE.to_owned(),
            sequence: 7,
            max_time: None,
        },
        policy_sequence: 1,
        policy_digest: [7; 32],
        authority: MintAuthority::Policy(PolicyAuthorityBinding {
            policy_digest: [7; 32],
            policy_sequence: 1,
            rule_index: 0,
            evaluated_at_ms: now_ms,
            governing_until_ms: now_ms + 600_000,
            scope: stellar_agent_core::mainnet::decision::AuthorityScope::Classic,
        }),
        chain_deadline_ms: None,
        restriction_end_ms: None,
        authorization_ttl_ms: 60_000,
        bindings: stellar_agent_network::mainnet::digest::BindingFacts {
            endpoint: None,
            signer: [2; 32],
            policy: [3; 32],
            enablement: [4; 32],
            witness: None,
            reservation: None,
            authority: [7; 32],
            audit: [8; 32],
            restriction: None,
        },
        holds: vec![],
        parent: None,
        operation: Some(OperationLink {
            operation_id: handle.id(),
            attempt_index: 1,
        }),
        floor: None,
        native_reservation: None,
    };
    let started = {
        let mut guard = writer.lock().expect("writer");
        OperationRecorder::new(&window, profile, &mut *guard, "begin")
            .begin_attempt(
                &handle,
                &AttemptRequest {
                    envelope: Some(AttemptEnvelope {
                        xdr: "AAAAENVELOPE".to_owned(),
                        unsigned_envelope_sha256: envelope,
                    }),
                    authorization: AttemptAuthorization::Mint(Box::new(mint.clone())),
                    send_by_ms: u64::MAX,
                },
            )
            .expect("begin")
    };
    window
        .claim_minted_for_test(profile, &mint, started.minted.as_ref().expect("minted"))
        .expect("claim");
    {
        let mut guard = writer.lock().expect("writer");
        let mut recorder = OperationRecorder::new(&window, profile, &mut *guard, "expose");
        recorder
            .expose(
                handle.id(),
                started.attempt_index,
                &ExposureIdentity::Classic {
                    envelope_sha256: envelope,
                    tx_hash,
                    sequence: 7,
                    max_time: 0,
                    receipt: stellar_agent_core::hex::encode(&envelope),
                },
                Some(1_000),
            )
            .expect("expose");
        recorder
            .transition(
                handle.id(),
                Some(started.attempt_index),
                OperationState::SentOutcomeUnknown,
                &TransitionEvidence::default(),
            )
            .expect("unknown");
    }
    open(&window, profile, &writer, UNEXPOSED_BUSINESS_ID, [0x6d; 32]);
    let entry = scope.pin_entry_ref();
    keyring_core::Entry::new(&entry.service, &entry.account)
        .expect("pin entry")
        .delete_credential()
        .expect("remove pin");
    let tx_hash = stellar_agent_core::hex::encode(&tx_hash);
    stellar_agent_core::profile::receipt::ReceiptStore::open(RETAINED_PROFILE)
        .expect("receipts")
        .try_begin_to(
            &stellar_agent_core::hex::encode(&envelope),
            &tx_hash,
            SEEDED_SOURCE,
            7,
            0,
            1000,
            &retained_destinations(),
        )
        .expect("stored destination fixture");
    tx_hash
}

fn retained_destinations() -> stellar_agent_core::profile::receipt::PaymentDestinations {
    use stellar_agent_core::profile::receipt::{OperationDestination, PaymentDestinations};
    PaymentDestinations::PerOperation(vec![
        OperationDestination {
            operation: 1,
            destination: SEEDED_SOURCE.to_owned(),
        },
        OperationDestination {
            operation: 7,
            destination: format!(
                "{}",
                stellar_strkey::ed25519::MuxedAccount {
                    ed25519: [7; 32],
                    id: u64::MAX
                }
            ),
        },
    ])
}

/// A retained Testnet operation that opened protected keeps its selection
/// and its `UNKNOWN` answer through a protection switch, with no endpoint
/// read; an operation without an exposed hash projects with no network.
#[tokio::test]
#[serial_test::serial]
async fn retained_testnet_record_keeps_its_selection_across_a_protection_switch() {
    let home = IsolatedHome::new();
    let _storage_home = stellar_agent_test_support::StellarAgentHomeGuard::new(home.path());
    keyring_core::set_default_store(Arc::new(
        stellar_agent_headless_keyring::store::HeadlessStore::new(
            home.keyring_path(),
            stellar_agent_headless_keyring::crypto::ProtectionMode::EnvKey(Arc::new(
                zeroize::Zeroizing::new(home.headless_key()),
            )),
        ),
    ));
    let protected = retained_profile(&home, true);
    save(&home, &protected);
    home.rotate_audit_key(RETAINED_PROFILE);
    let tx_hash = seed_retained(&protected);

    let mut first: Option<Value> = None;
    for current in [true, false, true] {
        save(&home, &retained_profile(&home, current));
        let status = home.run_ok(
            &[
                "tx",
                "status",
                "--business-id",
                EXPOSED_BUSINESS_ID,
                "--profile",
                RETAINED_PROFILE,
            ],
            &[],
        );
        let data = &status["data"];
        assert_eq!(data["tx_hash"], tx_hash.as_str(), "{status}");
        assert_eq!(data["business_id"], EXPOSED_BUSINESS_ID, "{status}");
        assert_eq!(
            data["record"]["destinations"],
            retained_destinations().to_stored().expect("destinations")
        );
        assert!(data["record"].get("destination").is_none());
        assert_eq!(
            data["chain_status"], "UNKNOWN",
            "protected={current}: {status}"
        );
        assert_eq!(data["operation"]["state"], "sent_outcome_unknown");
        assert!(data["operation"].get("provenance").is_none(), "{status}");
        match &first {
            Some(operation) => assert_eq!(
                &data["operation"], operation,
                "the projection survives the switch"
            ),
            None => first = Some(data["operation"].clone()),
        }

        let unexposed = home.run_ok(
            &[
                "tx",
                "status",
                "--business-id",
                UNEXPOSED_BUSINESS_ID,
                "--profile",
                RETAINED_PROFILE,
            ],
            &[],
        );
        for field in [
            "tx_hash",
            "chain_status",
            "ledger",
            "record",
            "reservation",
            "recovery",
        ] {
            assert!(
                unexposed["data"].get(field).is_none(),
                "{field}: {unexposed}"
            );
        }
        assert_eq!(unexposed["data"]["business_id"], UNEXPOSED_BUSINESS_ID);
        assert_eq!(
            unexposed["data"]["operation"]["business_id"],
            UNEXPOSED_BUSINESS_ID
        );

        let unknown = home.run(
            &[
                "tx",
                "status",
                "--business-id",
                UNKNOWN_BUSINESS_ID,
                "--profile",
                RETAINED_PROFILE,
            ],
            &[],
        );
        assert_eq!(unknown.code, 1, "{}", unknown.envelope);
        assert_eq!(unknown.error_code(), "operation.unknown");
    }
}

/// Clears an ordinary untimed Testnet exposure through CLI `tx receipt clear`
/// on a disposable shared wallet. The profile is standard and the operation
/// opens with standard provenance, so the public clear asks no oracle.
/// A separate direct library `ReadOracle::verify` check validates the public
/// Testnet RPC endpoint against the protected Testnet identity and protocol
/// rule, outside the clear and without configured independent providers.
/// Serial MCP `stellar_transaction_status` inspection confirms identical
/// cleared receipt status, retained operation identity, and released hold accounting.
#[tokio::test]
#[serial_test::serial]
async fn shared_wallet_cli_clear_is_visible_to_mcp_status() {
    use rand_core::RngCore as _;
    use stellar_agent_core::policy::pin::{self, Pin, PinScope};
    use stellar_agent_core::policy::state_lock::WindowStoreLock;
    use stellar_agent_core::policy::v1::criteria::state_store::{
        StateKey, WindowEntry, WindowLimit,
    };
    use stellar_agent_core::profile::ProtectionRequirements;
    use stellar_agent_core::profile::caip2::Caip2;
    use stellar_agent_core::profile::receipt::ReceiptStore;
    use stellar_agent_mcp::server::{StellarTransactionStatusArgs, WalletServer};
    use stellar_agent_network::ReadOracle;
    use stellar_agent_network::policy_state::{ChainScope, SubmissionHold};

    let home = IsolatedHome::new();
    let _storage_home = stellar_agent_test_support::StellarAgentHomeGuard::new(home.path());
    let shared_profile = Profile::builder_testnet_named(
        SHARED_PROFILE,
        "stellar-agent-signer",
        SHARED_PROFILE,
        "stellar-agent-nonce",
        SHARED_PROFILE,
    )
    .policy_engine(PolicyEngineKind::Noop)
    .protections(ProtectionSetting::Standard)
    .rpc_url(TESTNET_RPC_URL)
    .audit_log_path(
        home.path()
            .join("audit")
            .join(format!("{SHARED_PROFILE}.jsonl")),
    )
    .build();
    stellar_agent_core::profile::loader::save_to_dir(
        SHARED_PROFILE,
        &shared_profile,
        &home.path().join("profiles"),
    )
    .expect("save shared profile");
    home.rotate_audit_key(SHARED_PROFILE);
    keyring_core::set_default_store(Arc::new(
        stellar_agent_headless_keyring::store::HeadlessStore::new(
            home.keyring_path(),
            stellar_agent_headless_keyring::crypto::ProtectionMode::EnvKey(Arc::new(
                zeroize::Zeroizing::new(home.headless_key()),
            )),
        ),
    ));

    // Seed a library-produced untimed exposure with a fresh random hash so
    // live Testnet RPC reports `NOT_FOUND`.
    let mut tx_hash = [0u8; 32];
    let mut envelope = [0u8; 32];
    rand_core::OsRng.fill_bytes(&mut tx_hash);
    rand_core::OsRng.fill_bytes(&mut envelope);
    let tx_hash_hex = stellar_agent_core::hex::encode(&tx_hash);
    let envelope_hex = stellar_agent_core::hex::encode(&envelope);

    let window = PersistedWindowStore::for_profile(SHARED_PROFILE);
    std::fs::create_dir_all(window.path().parent().expect("policy directory"))
        .expect("policy directory");
    let scope = PinScope::for_profile(window.path(), &shared_profile);
    {
        let lock =
            WindowStoreLock::acquire_for(window.path(), &shared_profile.policy_window_state_key_id)
                .expect("window lock");
        pin::write_for_test(&lock, &scope, &Pin::new(1, [7; 32], [9; 32]).expect("pin"))
            .expect("write pin");
    }
    let writer = Arc::new(Mutex::new(
        AuditWriter::open(
            window
                .path()
                .with_file_name(format!("{SHARED_PROFILE}.seed.jsonl")),
            None,
        )
        .expect("seed writer"),
    ));
    let now_ms = stellar_agent_core::timefmt::now_unix_ms().expect("clock");
    let handle = open(
        &window,
        &shared_profile,
        &writer,
        SHARED_BUSINESS_ID,
        tx_hash,
    );
    let mint = MintRequest {
        pair_policy: stellar_agent_core::profile::receipt::PairExclusionPolicy::Checked,
        intent_digest: Some(tx_hash),
        predecessor: None,
        approval_operation: None,
        chain: shared_profile.chain_id,
        consumer: stellar_agent_network::mainnet::MainnetConsumer::CliPay,
        binding: DomainBinding::Transaction {
            unsigned_envelope_sha256: envelope,
            tx_hash,
            source: SEEDED_SOURCE.to_owned(),
            sequence: 11,
            max_time: None,
        },
        policy_sequence: 1,
        policy_digest: [7; 32],
        authority: MintAuthority::Policy(PolicyAuthorityBinding {
            policy_digest: [7; 32],
            policy_sequence: 1,
            rule_index: 0,
            evaluated_at_ms: now_ms,
            governing_until_ms: now_ms + 600_000,
            scope: stellar_agent_core::mainnet::decision::AuthorityScope::Classic,
        }),
        chain_deadline_ms: None,
        restriction_end_ms: None,
        authorization_ttl_ms: 60_000,
        bindings: stellar_agent_network::mainnet::digest::BindingFacts {
            endpoint: None,
            signer: [2; 32],
            policy: [3; 32],
            enablement: [4; 32],
            witness: None,
            reservation: None,
            authority: [7; 32],
            audit: [8; 32],
            restriction: None,
        },
        holds: vec![],
        parent: None,
        operation: Some(OperationLink {
            operation_id: handle.id(),
            attempt_index: 1,
        }),
        floor: None,
        native_reservation: None,
    };
    let started = {
        let mut guard = writer.lock().expect("writer");
        OperationRecorder::new(&window, &shared_profile, &mut *guard, "begin")
            .begin_attempt(
                &handle,
                &AttemptRequest {
                    envelope: Some(AttemptEnvelope {
                        xdr: "AAAAENVELOPE".to_owned(),
                        unsigned_envelope_sha256: envelope,
                    }),
                    authorization: AttemptAuthorization::Mint(Box::new(mint.clone())),
                    send_by_ms: u64::MAX,
                },
            )
            .expect("begin")
    };
    window
        .claim_minted_for_test(
            &shared_profile,
            &mint,
            started.minted.as_ref().expect("minted"),
        )
        .expect("claim");
    {
        let mut guard = writer.lock().expect("writer");
        let mut recorder = OperationRecorder::new(&window, &shared_profile, &mut *guard, "expose");
        recorder
            .expose(
                handle.id(),
                started.attempt_index,
                &ExposureIdentity::Classic {
                    envelope_sha256: envelope,
                    tx_hash,
                    sequence: 11,
                    max_time: 0,
                    receipt: envelope_hex.clone(),
                },
                Some(1_000),
            )
            .expect("expose");
        recorder
            .transition(
                handle.id(),
                Some(started.attempt_index),
                OperationState::SentOutcomeUnknown,
                &TransitionEvidence::default(),
            )
            .expect("unknown");
    }
    let pin_entry = scope.pin_entry_ref();
    keyring_core::Entry::new(&pin_entry.service, &pin_entry.account)
        .expect("pin entry")
        .delete_credential()
        .expect("remove pin");

    let receipts = ReceiptStore::open(SHARED_PROFILE).expect("receipt store");
    receipts
        .try_begin_to(
            &envelope_hex,
            &tx_hash_hex,
            SEEDED_SOURCE,
            11,
            0,
            1_000,
            &retained_destinations(),
        )
        .expect("receipt begin");
    receipts
        .mark_submitted(&envelope_hex)
        .expect("receipt submitted");
    window
        .record_pending(
            &shared_profile,
            &[WindowEntry::new(
                StateKey::new(SHARED_PROFILE, 1, "native", 86_400),
                now_ms,
                75,
                WindowLimit::Amount {
                    asset: "native".to_owned(),
                    window: "1d".to_owned(),
                    max_stroops: 1_000_000,
                },
            )],
            &SubmissionHold {
                destinations: retained_destinations(),
                chain_scope: ChainScope::for_chain(shared_profile.chain_id),
                id: envelope_hex.clone(),
                tx_hash: tx_hash_hex.clone(),
                source: SEEDED_SOURCE.to_owned(),
                sequence: 11,
                max_time: 0,
                pending_since_ms: now_ms.saturating_sub(400_000),
                submission_ledger: 1_000,
                submission_anchor: None,
                operator_required: false,
            },
        )
        .expect("record untimed hold");
    assert_eq!(
        window
            .pending_reservations(&shared_profile)
            .expect("pending reservations before clear")
            .len(),
        1,
        "seeded untimed hold is pending before clear"
    );

    // This direct library ReadOracle::verify check validates the public Testnet
    // RPC endpoint against the protected Testnet identity and protocol rule,
    // outside the clear and without configured independent providers.
    // The clear asks no oracle: the profile and opening provenance are standard.
    // The fresh hash is NOT_FOUND.
    let oracle_client = StellarRpcClient::new(TESTNET_RPC_URL).expect("testnet client");
    let protected_testnet =
        ProtectionRequirements::derive(Caip2::Testnet, Some(ProtectionSetting::MainnetEquivalent))
            .expect("protected testnet requirements");
    let oracle_deadline = tokio::time::Instant::now() + Duration::from_secs(30);
    let checked = ReadOracle::verify(&oracle_client, protected_testnet, oracle_deadline)
        .await
        .expect("live testnet RPC satisfies protected testnet ReadOracle");
    assert_eq!(checked.requirements(), protected_testnet);
    let tx_status = checked
        .client()
        .get_transaction_status(&tx_hash_hex)
        .await
        .expect("live testnet getTransaction");
    assert_eq!(tx_status.status, "NOT_FOUND");

    // CLI clears the untimed exposure on the shared wallet.
    let cleared = home.run_ok(
        &[
            "tx",
            "receipt",
            "clear",
            &envelope_hex,
            "--profile",
            SHARED_PROFILE,
            "--acknowledge",
            "--acknowledge-unbounded",
        ],
        &[],
    );
    assert_eq!(cleared["data"]["envelope_hash"], envelope_hex, "{cleared}");
    assert_eq!(cleared["data"]["reservation_released"], true, "{cleared}");
    assert!(
        window
            .pending_reservations(&shared_profile)
            .expect("pending reservations after clear")
            .is_empty(),
        "clearing the untimed hold releases the pending reservation"
    );

    let cli_after = home.run_ok(
        &[
            "tx",
            "status",
            "--business-id",
            SHARED_BUSINESS_ID,
            "--profile",
            SHARED_PROFILE,
        ],
        &[],
    );
    let cli_data = &cli_after["data"];
    assert_eq!(cli_data["tx_hash"], tx_hash_hex, "{cli_after}");
    assert_eq!(cli_data["chain_status"], "NOT_FOUND", "{cli_after}");
    assert_eq!(
        cli_data["record"]["envelope_hash"], envelope_hex,
        "{cli_after}"
    );
    assert_eq!(
        cli_data["record"]["status"], "cleared_by_operator",
        "{cli_after}"
    );
    assert_eq!(cli_data["record"]["reservation_open"], false, "{cli_after}");
    assert_eq!(
        cli_data["record"]["destinations"],
        retained_destinations().to_stored().expect("destinations")
    );
    assert!(
        cli_data["record"].get("destination").is_none(),
        "{cli_after}"
    );
    // CLI `present_status::<false>` omits absent optional fields and carries
    // no `pending_reservations` member.
    assert!(cli_data.get("reservation").is_none(), "{cli_after}");
    assert!(
        cli_data.get("pending_reservations").is_none(),
        "{cli_after}"
    );
    assert_eq!(cli_data["operation"]["state"], "cancelled", "{cli_after}");
    assert_eq!(cli_data["operation"]["hold"]["held"], false, "{cli_after}");
    assert_eq!(
        cli_data["operation"]["business_id"], SHARED_BUSINESS_ID,
        "{cli_after}"
    );
    assert!(
        cli_data["operation"].get("provenance").is_none(),
        "{cli_after}"
    );

    // Serially inspect the exact same shared wallet through MCP
    // `stellar_transaction_status`: receipt status, retained operation
    // identity, and released hold accounting must agree.
    let server = WalletServer::new(shared_profile).expect("WalletServer::new");
    for (hash, business_id) in [
        (None, Some(SHARED_BUSINESS_ID)),
        (Some(tx_hash_hex.as_str()), Some(SHARED_BUSINESS_ID)),
        (Some(tx_hash_hex.as_str()), None),
    ] {
        let result = server
            .call_stellar_transaction_status(StellarTransactionStatusArgs {
                chain_id: "stellar:testnet".to_owned(),
                tx_hash: hash.map(str::to_owned),
                business_id: business_id.map(str::to_owned),
                retry_recovery: false,
            })
            .await
            .expect("mcp status result");
        assert_ne!(result.is_error, Some(true), "{result:?}");
        let mcp: Value = serde_json::from_str(&result.content[0].as_text().expect("text").text)
            .expect("mcp envelope");
        assert_eq!(mcp["ok"], true, "{mcp}");
        let data = &mcp["data"];
        assert_eq!(data["tx_hash"], tx_hash_hex, "{mcp}");
        assert_eq!(data["chain_status"], "NOT_FOUND", "{mcp}");
        assert_eq!(data["record"]["envelope_hash"], envelope_hex, "{mcp}");
        assert_eq!(data["record"]["status"], "cleared_by_operator", "{mcp}");
        assert_eq!(data["record"]["reservation_open"], false, "{mcp}");
        assert_eq!(
            data["record"]["destinations"],
            cli_data["record"]["destinations"]
        );
        assert!(data["record"].get("destination").is_none());
        // MCP `present_status::<true>` renders an absent `reservation` as
        // `null` and carries no `pending_reservations` member.
        assert_eq!(data.get("reservation"), Some(&Value::Null), "{mcp}");
        assert!(data.get("pending_reservations").is_none(), "{mcp}");
        assert_eq!(
            data["operation"], cli_data["operation"],
            "MCP and CLI report identical retained operation projection: {mcp}"
        );
    }

    let unknown = server
        .call_stellar_transaction_status(StellarTransactionStatusArgs {
            chain_id: "stellar:testnet".to_owned(),
            tx_hash: None,
            business_id: Some(UNKNOWN_BUSINESS_ID.to_owned()),
            retry_recovery: false,
        })
        .await
        .expect("mcp unknown result");
    let unknown_env: Value =
        serde_json::from_str(&unknown.content[0].as_text().expect("text").text)
            .expect("mcp unknown envelope");
    assert_eq!(unknown.is_error, Some(true), "{unknown_env}");
    assert_eq!(
        unknown_env["error"]["code"], "operation.unknown",
        "{unknown_env}"
    );
}
