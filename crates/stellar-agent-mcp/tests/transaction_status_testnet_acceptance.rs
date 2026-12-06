//! Testnet acceptance: `stellar_transaction_status` selects its target from
//! the authenticated wallet state on Testnet.
//!
//! # What this proves
//!
//! Live portion: a real submitted Testnet transaction, the Friendbot funding
//! of a fresh account, is reported by the tool with the chain's `SUCCESS` for
//! that hash and `operation: null`, since the wallet retains no operation for
//! it. An unknown business id, alone and beside the hash, gives
//! `operation.unknown`.
//!
//! Fixture portion, no endpoint: a retained Testnet operation is seeded
//! through the library's own producers (open, mint, claim, expose,
//! `sent_outcome_unknown`) under a profile that opened with
//! mainnet-equivalent protections. The server's endpoint names a host that
//! does not resolve, so any request would fail the call. A server started
//! on the protected profile, then on the same profile switched to standard
//! and back, reports the same projection with `UNKNOWN` for its business
//! id: the tool answers from cached results and asks no endpoint, and its
//! protected settlement through MCP stays deferred.
//! An unexposed operation projects locally with explicit null hash facts.
//!
//! # What this does not prove
//!
//! Public protected-Testnet submission stays latched, so the retained record
//! comes from the library, not from a public tool. No portion claims paired
//! protected-Testnet settlement or recovery, which a later delivery owns. MCP
//! has no operator clear. The serial shared-wallet case inspecting a CLI clear
//! through MCP lives in
//! `status_receipt_testnet_acceptance::shared_wallet_cli_clear_is_visible_to_mcp_status`.
//!
//! Gated behind `testnet-acceptance`:
//!
//! ```text
//! cargo test -p stellar-agent-mcp --features testnet-acceptance \
//!   --test transaction_status_testnet_acceptance
//! ```

#![cfg(feature = "testnet-acceptance")]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "test-only; panics and unwraps are acceptable in testnet acceptance tests"
)]

use std::sync::Mutex;
use std::time::Duration;

use serde_json::Value;
use serial_test::serial;
use stellar_agent_core::audit_log::AuditWriter;
use stellar_agent_core::profile::ProtectionSetting;
use stellar_agent_core::profile::schema::{PolicyEngineKind, Profile};
use stellar_agent_mcp::server::{StellarTransactionStatusArgs, WalletServer};
use stellar_agent_network::policy_state::{
    AttemptAuthorization, AttemptEnvelope, AttemptRequest, BusinessId, DomainBinding,
    ExposureIdentity, IntentSlot, MintAuthority, MintRequest, OpenOutcome, OpenRequest,
    OperationKind, OperationLink, OperationRecorder, OperationState, OperationTool,
    PersistedWindowStore, PolicyAuthorityBinding, TransitionEvidence,
};
use stellar_agent_test_support::keyring_mock;

const TESTNET_RPC_URL: &str = "https://soroban-testnet.stellar.org";
const TESTNET_FRIENDBOT_URL: &str = "https://friendbot.stellar.org";
const TESTNET_CHAIN_ID: &str = "stellar:testnet";

/// An endpoint host that does not resolve: any request fails the call.
const UNREACHABLE_RPC_URL: &str = "https://rpc.example.invalid";

/// The profile of the fixture portion.
const RETAINED_PROFILE: &str = "transaction-status-retained";

/// A business id no operation carries.
const UNKNOWN_BUSINESS_ID: &str = "transaction-status-unknown";

/// The retained operation with an exposed classic hash.
const EXPOSED_BUSINESS_ID: &str = "retained-exposed";

/// A retained operation without an exposed hash.
const UNEXPOSED_BUSINESS_ID: &str = "retained-unexposed";

/// The source account of the seeded exposure.
const SEEDED_SOURCE: &str = "GAQAA5L65LSYH7CQ3VTJ7F3HHLGCL3DSLAR2Y47263D56MNNGHSQSTVY";

/// A fresh G-strkey from the operating system's random source.
fn fresh_address() -> String {
    let mut seed = [0u8; 32];
    rand_core::RngCore::fill_bytes(&mut rand_core::OsRng, &mut seed);
    stellar_strkey::ed25519::PublicKey(
        ed25519_dalek::SigningKey::from_bytes(&seed)
            .verifying_key()
            .to_bytes(),
    )
    .to_string()
    .as_str()
    .to_owned()
}

/// Funds a fresh account through Friendbot and returns the hash of the
/// funding transaction it submitted.
async fn friendbot_transaction_hash() -> String {
    let address = fresh_address();
    let response = stellar_agent_test_support::testnet_helpers::friendbot_funding_request(format!(
        "{TESTNET_FRIENDBOT_URL}?addr={address}"
    ))
    .await
    .expect("Friendbot answers");
    assert!(
        response.status().is_success(),
        "Friendbot funds {address}: {}",
        response.status()
    );
    let body: Value =
        serde_json::from_str(&response.text().await.expect("Friendbot body")).expect("JSON body");
    let hash = body["hash"]
        .as_str()
        .unwrap_or_else(|| panic!("the Friendbot answer names its transaction: {body}"));
    assert_eq!(hash.len(), 64, "{body}");
    hash.to_owned()
}

/// Calls the tool with the selectors and returns its envelope.
async fn status(server: &WalletServer, tx_hash: Option<&str>, business_id: Option<&str>) -> Value {
    let result = server
        .call_stellar_transaction_status(StellarTransactionStatusArgs {
            chain_id: TESTNET_CHAIN_ID.to_owned(),
            tx_hash: tx_hash.map(str::to_owned),
            business_id: business_id.map(str::to_owned),
            retry_recovery: false,
        })
        .await
        .expect("tool result");
    let text = &result.content[0].as_text().expect("text").text;
    serde_json::from_str(text).expect("envelope")
}

/// The tool reports a real submitted Testnet hash from the chain, with no
/// retained operation, and refuses an unknown business id.
#[tokio::test]
#[serial]
async fn status_tool_selects_a_real_testnet_hash() {
    let storage_sandbox =
        stellar_agent_test_support::sandbox::StateSandbox::new().expect("storage sandbox");
    let _storage_home =
        stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
    keyring_mock::install().expect("mock keyring store init");
    let tx_hash = friendbot_transaction_hash().await;

    let mut profile = Profile::builder_testnet(
        "stellar-agent-signer",
        "transaction-status-live",
        "stellar-agent-nonce",
        "transaction-status-live",
    )
    .with_noop_engine()
    .build();
    profile.rpc_url = TESTNET_RPC_URL.to_owned();
    profile.audit_log_path = storage_sandbox.path().join("audit.jsonl");
    let server = WalletServer::new(profile).expect("WalletServer::new");

    let mut settled = None;
    for _ in 0..30 {
        let answer = status(&server, Some(&tx_hash), None).await;
        assert_eq!(answer["ok"], true, "{answer}");
        if answer["data"]["chain_status"] == "SUCCESS" {
            settled = Some(answer);
            break;
        }
        tokio::time::sleep(Duration::from_secs(2)).await;
    }
    let settled = settled.expect("the funding transaction confirms within the poll window");
    assert_eq!(settled["data"]["tx_hash"], tx_hash.as_str(), "{settled}");
    assert_eq!(
        settled["data"]["operation"],
        Value::Null,
        "the wallet retains no operation for it: {settled}"
    );

    for (hash, business_id) in [
        (None, Some(UNKNOWN_BUSINESS_ID)),
        (Some(tx_hash.as_str()), Some(UNKNOWN_BUSINESS_ID)),
    ] {
        let refused = status(&server, hash, business_id).await;
        assert_eq!(
            refused["error"]["code"], "operation.unknown",
            "{hash:?}: {refused}"
        );
    }
}

/// The fixture profile, protected when `protected`.
fn retained_profile(root: &std::path::Path, protected: bool) -> Profile {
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
    .audit_log_path(root.join(format!("{RETAINED_PROFILE}.jsonl")))
    .build()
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

/// Seeds the exposed retained operation under the policy pin a mint
/// compares with, then removes the pin. Returns the exposed hash.
fn seed_retained(root: &std::path::Path, profile: &Profile) -> String {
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
    let writer = Mutex::new(AuditWriter::open(root.join("seed.jsonl"), None).expect("seed writer"));
    let tx_hash = [0x5d; 32];
    let envelope = [0xa2; 32];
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
            &stellar_agent_core::profile::receipt::PaymentDestinations::Single(format!(
                "{}",
                stellar_strkey::ed25519::MuxedAccount {
                    ed25519: [7; 32],
                    id: u64::MAX
                }
            )),
        )
        .expect("stored destination fixture");
    tx_hash
}

/// A retained Testnet operation that opened protected keeps its selection
/// and its `UNKNOWN` answer under a server started on the protected profile
/// and one started after the switch to standard, with no endpoint read.
#[tokio::test]
#[serial]
async fn status_tool_keeps_a_retained_selection_across_a_protection_switch() {
    let storage_sandbox =
        stellar_agent_test_support::sandbox::StateSandbox::new().expect("storage sandbox");
    let _storage_home =
        stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
    keyring_mock::install().expect("mock keyring store init");
    let tx_hash = seed_retained(
        storage_sandbox.path(),
        &retained_profile(storage_sandbox.path(), true),
    );

    let mut first: Option<Value> = None;
    for protected in [true, false, true] {
        let server = WalletServer::new(retained_profile(storage_sandbox.path(), protected))
            .expect("WalletServer::new");
        for (hash, business_id) in [
            (None, Some(EXPOSED_BUSINESS_ID)),
            (Some(tx_hash.as_str()), Some(EXPOSED_BUSINESS_ID)),
            (Some(tx_hash.as_str()), None),
        ] {
            let answer = status(&server, hash, business_id).await;
            assert_eq!(answer["ok"], true, "protected={protected}: {answer}");
            let data = &answer["data"];
            assert_eq!(data["tx_hash"], tx_hash.as_str(), "{answer}");
            assert_eq!(
                data.get("business_id"),
                business_id.map(Value::from).as_ref(),
                "{answer}"
            );
            assert_eq!(data["chain_status"], "UNKNOWN", "{answer}");
            assert_eq!(
                data["operation"]["state"], "sent_outcome_unknown",
                "{answer}"
            );
            assert_eq!(
                data["record"]["destination"],
                format!(
                    "{}",
                    stellar_strkey::ed25519::MuxedAccount {
                        ed25519: [7; 32],
                        id: u64::MAX
                    }
                )
            );
            assert!(data["record"].get("destinations").is_none());
            assert_eq!(data["record"].get("failure_code"), Some(&Value::Null));
            assert!(data["operation"].get("provenance").is_none(), "{answer}");
            match &first {
                Some(operation) => assert_eq!(&data["operation"], operation, "{answer}"),
                None => first = Some(data["operation"].clone()),
            }
        }
        let unexposed = status(&server, None, Some(UNEXPOSED_BUSINESS_ID)).await;
        assert_eq!(unexposed["ok"], true, "{unexposed}");
        for field in ["tx_hash", "chain_status", "ledger", "record", "reservation"] {
            assert_eq!(
                unexposed["data"].get(field),
                Some(&Value::Null),
                "{field}: {unexposed}"
            );
        }
        assert_eq!(unexposed["data"]["business_id"], UNEXPOSED_BUSINESS_ID);
        assert_eq!(
            unexposed["data"]["operation"]["business_id"],
            UNEXPOSED_BUSINESS_ID
        );
        assert!(unexposed["data"].get("recovery").is_none());
        let refused = status(&server, None, Some(UNKNOWN_BUSINESS_ID)).await;
        assert_eq!(refused["error"]["code"], "operation.unknown", "{refused}");
    }
}
